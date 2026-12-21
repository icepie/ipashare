package svc

import (
	"archive/zip"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"ipashare/internal/model"
	"ipashare/pkg/appstore"
	"ipashare/pkg/conf"
	"ipashare/pkg/e"
	"ipashare/pkg/openssl"
	"ipashare/pkg/sign"
	"ipashare/pkg/tools"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type CertPortal struct {
	Service
}

type CertBundle struct {
	BundleUUID         string    `json:"bundle_uuid"`
	UDID               string    `json:"udid"`
	P12Password        string    `json:"p12_password"`
	P12Path            string    `json:"-"`
	ProvisionPath      string    `json:"-"`
	ZipPath            string    `json:"-"`
	FeatherProfileUUID string    `json:"feather_profile_uuid"`
	FeatherName        string    `json:"feather_name"`
	FeatherVersion     string    `json:"feather_version"`
	ExpiresAt          time.Time `json:"expires_at"`
}

type certTokenEntry struct {
	ExpiresAt   time.Time
	KeyAuthKey  string
	KeyUsername string
	IsStaticKey bool
}

var (
	certTokenMu sync.Mutex
	certTokens  = make(map[string]certTokenEntry)

	certKeyDeductMu sync.Mutex

	certBundleMu sync.RWMutex
	certBundles  = make(map[string]*CertBundle)
)

// ValidateStaticCertKey 校验可选的静态备用口令（仅当 SERVER_CERTKEY 非空时生效）
func ValidateStaticCertKey(provided string) bool {
	expected := strings.TrimSpace(conf.Server.CertKey)
	if expected == "" {
		return false
	}
	provided = strings.TrimSpace(provided)
	if len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// ParseCertCredentials 支持 "username" + "password" 或单字段 "username:password"
func ParseCertCredentials(username, password, combined string) (string, string) {
	u := strings.TrimSpace(username)
	p := strings.TrimSpace(password)
	if u == "" && p == "" && strings.TrimSpace(combined) != "" {
		c := strings.TrimSpace(combined)
		if idx := strings.Index(c, ":"); idx > 0 {
			u = strings.TrimSpace(c[:idx])
			p = strings.TrimSpace(c[idx+1:])
		} else {
			p = c
		}
	}
	return u, p
}

func makeBasicAuthKey(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

// VerifyManagedKey 校验后台「密钥管理」中的限次/一次性口令（不扣减，仅校验有效且剩余次数 > 0）
func (c *CertPortal) VerifyManagedKey(username, password string) (*model.Key, string, error) {
	if username == "" || password == "" {
		return nil, "", errors.New("请输入有效的口令账号和密码")
	}
	authKey := makeBasicAuthKey(username, password)
	key, err := c.store.Key.Query(authKey)
	if err != nil || key == nil {
		return nil, "", errors.New("口令账号或密码错误")
	}
	if key.Num <= 0 {
		return nil, "", errors.New("该口令可用次数已用完，请联系管理员获取新口令")
	}
	return key, authKey, nil
}

// ReserveManagedKey 原子检查并预扣 1 次可用次数（防止并发双花）
func (c *CertPortal) ReserveManagedKey(authKey string) (string, error) {
	certKeyDeductMu.Lock()
	defer certKeyDeductMu.Unlock()

	key, err := c.store.Key.Query(authKey)
	if err != nil || key == nil {
		return "", errors.New("口令不存在或已被删除")
	}
	if key.Num <= 0 {
		return "", errors.New("该口令可用次数已用完")
	}
	if err := c.store.Key.SubNum(key.Username); err != nil {
		return "", err
	}
	return key.Username, nil
}

// RefundManagedKey 当 Apple API / 证书生成失败时退回 1 次可用次数
func (c *CertPortal) RefundManagedKey(authKey string) {
	certKeyDeductMu.Lock()
	defer certKeyDeductMu.Unlock()

	key, err := c.store.Key.Query(authKey)
	if err != nil || key == nil {
		return
	}
	_ = c.store.Key.UpdateNum(key.Username, key.Num+1)
}

// CreateUDIDToken 生成一次性 UDID 回调令牌（15 分钟有效）
func CreateUDIDToken(authKey, username string, isStatic bool) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	now := time.Now()
	certTokenMu.Lock()
	for k, entry := range certTokens {
		if now.After(entry.ExpiresAt) {
			delete(certTokens, k)
		}
	}
	certTokens[token] = certTokenEntry{
		ExpiresAt:   now.Add(15 * time.Minute),
		KeyAuthKey:  authKey,
		KeyUsername: username,
		IsStaticKey: isStatic,
	}
	certTokenMu.Unlock()
	return token, nil
}

// ConsumeUDIDToken 核销一次性 UDID 回调令牌并返回关联口令信息
func ConsumeUDIDToken(token string) (certTokenEntry, bool) {
	if token == "" {
		return certTokenEntry{}, false
	}
	certTokenMu.Lock()
	defer certTokenMu.Unlock()
	entry, ok := certTokens[token]
	if !ok {
		return certTokenEntry{}, false
	}
	delete(certTokens, token)
	if time.Now().After(entry.ExpiresAt) {
		return certTokenEntry{}, false
	}
	return entry, true
}

// GetCertBundle 获取未过期的证书打包结果
func GetCertBundle(bundleUUID string) (*CertBundle, bool) {
	certBundleMu.RLock()
	b, ok := certBundles[bundleUUID]
	certBundleMu.RUnlock()
	if !ok || time.Now().After(b.ExpiresAt) {
		return nil, false
	}
	return b, true
}

// ProvisionForUDID 为设备注册 UDID、生成专属 Ad Hoc 描述文件与 .p12，并异步签名 Feather（若已上传）
func (c *CertPortal) ProvisionForUDID(udid string) (*CertBundle, error) {
	udid = strings.TrimSpace(udid)
	if udid == "" {
		return nil, errors.New("UDID 不能为空")
	}

	deviceID, appleDeveloper, err := c.resolveOrBindDevice(udid)
	if err != nil {
		return nil, e.NewWithStack(e.ErrSign, err)
	}

	authorize := appstore.Authorize{
		P8:  appleDeveloper.P8,
		Iss: appleDeveloper.Iss,
		Kid: appleDeveloper.Kid,
	}

	bundleUUID := uuid.New().String()
	profileResponse, err := authorize.CreateProfile(bundleUUID, appleDeveloper.BundleIds, appleDeveloper.CerID, deviceID)
	if err != nil {
		return nil, e.NewWithStack(e.ErrAppstoreAPI, err)
	}

	bundleDir := path.Join(conf.Apple.TemporaryFilePath, "cert_"+bundleUUID)
	provisionPath := path.Join(bundleDir, "profile.mobileprovision")
	p12Path := path.Join(bundleDir, "cert.p12")
	zipPath := path.Join(bundleDir, "cert-bundle.zip")

	if err := tools.Base64ToFile(profileResponse.Data.Attributes.ProfileContent, provisionPath); err != nil {
		return nil, e.NewWithStack(e.ErrSign, err)
	}

	p12Password := conf.Server.EffectiveP12Password()
	keyPath := path.Join(conf.Apple.AppleDeveloperPath, appleDeveloper.Iss, "key.key")
	pemPath := path.Join(conf.Apple.AppleDeveloperPath, appleDeveloper.Iss, "pem.pem")
	if err := openssl.GenP12(keyPath, pemPath, p12Path, p12Password); err != nil {
		return nil, e.NewWithStack(e.ErrSign, err)
	}

	if err := buildCertBundleZip(zipPath, p12Path, provisionPath, udid, p12Password); err != nil {
		return nil, e.NewWithStack(e.ErrSign, err)
	}

	bundle := &CertBundle{
		BundleUUID:    bundleUUID,
		UDID:          udid,
		P12Password:   p12Password,
		P12Path:       p12Path,
		ProvisionPath: provisionPath,
		ZipPath:       zipPath,
		ExpiresAt:     time.Now().Add(30 * time.Minute),
	}

	if featherIPA := c.findFeatherIPA(); featherIPA != nil {
		featherProfileUUID := uuid.New().String()
		featherProvisionPath := path.Join(conf.Apple.TemporaryFilePath, featherProfileUUID, "mobileprovision.mobileprovision")
		if err := copyFile(provisionPath, featherProvisionPath); err == nil {
			bundle.FeatherProfileUUID = featherProfileUUID
			bundle.FeatherName = featherIPA.Name
			bundle.FeatherVersion = featherIPA.Version
			go sign.Push(&sign.Stream{
				ProfileUUID:         featherProfileUUID,
				Iss:                 appleDeveloper.Iss,
				MobileprovisionPath: featherProvisionPath,
				IpaUUID:             featherIPA.UUID,
				BundleIdentifier:    featherIPA.BundleIdentifier,
				Version:             featherIPA.Version,
				Name:                featherIPA.Name,
				Summary:             featherIPA.Summary,
			})
		}
	}

	certBundleMu.Lock()
	certBundles[bundleUUID] = bundle
	certBundleMu.Unlock()

	go func(id, dir string) {
		time.Sleep(30 * time.Minute)
		certBundleMu.Lock()
		delete(certBundles, id)
		certBundleMu.Unlock()
		_ = os.RemoveAll(dir)
	}(bundleUUID, bundleDir)

	return bundle, nil
}

func (c *CertPortal) resolveOrBindDevice(udid string) (string, *model.AppleDeveloper, error) {
	appleDevices, err := c.store.AppleDevice.Find(udid)
	if err != nil && err != gorm.ErrRecordNotFound {
		return "", nil, err
	}
	if appleDevices != nil {
		for _, device := range appleDevices {
			appleDeveloper, err := c.store.AppleDeveloper.Query(device.Iss)
			if err != nil && err != gorm.ErrRecordNotFound {
				return "", nil, err
			}
			if err == gorm.ErrRecordNotFound {
				continue
			}
			authorize := appstore.Authorize{
				P8:  appleDeveloper.P8,
				Iss: appleDeveloper.Iss,
				Kid: appleDeveloper.Kid,
			}
			_, ok, _ := authorize.GetAvailableDevice(device.DeviceID)
			if ok {
				return device.DeviceID, appleDeveloper, nil
			}
		}
	}

	for {
		appleDeveloper, err := c.store.AppleDeveloper.GetUsable()
		if err != nil {
			return "", nil, err
		}
		authorize := appstore.Authorize{
			P8:  appleDeveloper.P8,
			Iss: appleDeveloper.Iss,
			Kid: appleDeveloper.Kid,
		}
		devicesResponse, ok, err := authorize.GetAvailableDeviceByUDID(udid)
		if err != nil {
			_ = c.store.AppleDeveloper.UpdateSetup(appleDeveloper.Iss, appleDeveloper.Limit, false)
			continue
		}
		if !ok {
			devicesResponse, err = authorize.AddAvailableDevice(udid)
			if err != nil {
				_ = c.store.AppleDeveloper.UpdateSetup(appleDeveloper.Iss, appleDeveloper.Limit, false)
				continue
			}
			err = c.store.AppleDevice.Create(&model.AppleDevice{
				UDID:        udid,
				Iss:         appleDeveloper.Iss,
				DeviceID:    devicesResponse.Data.ID,
				AddedDate:   devicesResponse.Data.Attributes.AddedDate,
				Name:        devicesResponse.Data.Attributes.Name,
				DeviceClass: devicesResponse.Data.Attributes.DeviceClass,
				DeviceModel: devicesResponse.Data.Attributes.Model,
				Platform:    devicesResponse.Data.Attributes.Platform,
				Status:      devicesResponse.Data.Attributes.Status,
			})
			if err != nil {
				return "", nil, err
			}
		}
		return devicesResponse.Data.ID, appleDeveloper, nil
	}
}

func (c *CertPortal) findFeatherIPA() *model.AppleIPA {
	if targetUUID := strings.TrimSpace(conf.Server.FeatherUUID); targetUUID != "" {
		if ipa, err := c.store.AppleIPA.Query(targetUUID); err == nil && ipa != nil {
			return ipa
		}
	}
	page, pageSize := 1, 5
	ipas, _, err := c.store.AppleIPA.List("Feather", &page, &pageSize)
	if err == nil && len(ipas) > 0 {
		return &ipas[0]
	}
	return nil
}

func copyFile(src, dst string) error {
	if err := tools.MkdirAll(dst); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func buildCertBundleZip(zipPath, p12Path, provisionPath, udid, p12Password string) error {
	if err := tools.MkdirAll(zipPath); err != nil {
		return err
	}
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer zf.Close()

	zw := zip.NewWriter(zf)
	defer zw.Close()

	addFile := func(srcPath, name string) error {
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, f)
		return err
	}

	if err := addFile(p12Path, filepath.Base(p12Path)); err != nil {
		return err
	}
	if err := addFile(provisionPath, filepath.Base(provisionPath)); err != nil {
		return err
	}

	readme, err := zw.Create("README.txt")
	if err != nil {
		return err
	}
	content := fmt.Sprintf(
		"iOS Ad Hoc 自签证书包\n"+
			"====================\n"+
			"设备 UDID: %s\n"+
			"P12 证书密码: %s\n\n"+
			"Feather 导入步骤：\n"+
			"1. 安装并打开 Feather -> 设置 -> 证书 -> 点击 +\n"+
			"2. 导入 profile.mobileprovision 与 cert.p12，密码填 %s\n"+
			"3. 导入任意 .ipa 文件即可在 iPhone 本地无限签名安装\n",
		udid, p12Password, p12Password,
	)
	_, err = readme.Write([]byte(content))
	return err
}
