package v1

import (
	"bytes"
	"fmt"
	"io/ioutil"
	"ipashare/internal/api"
	"ipashare/internal/svc"
	"ipashare/pkg/conf"
	"ipashare/pkg/e"
	"ipashare/pkg/ipa"
	"ipashare/pkg/sign"
	"net/http"
	"net/url"
	"strings"
	"text/template"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type CertPortal struct {
	api.Base
}

const certMobileConfigTemp = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>PayloadContent</key>
        <dict>
            <key>URL</key>
            <string>{{ .URL }}</string>
            <key>DeviceAttributes</key>
            <array>
                <string>UDID</string>
                <string>VERSION</string>
                <string>PRODUCT</string>
            </array>
        </dict>
        <key>PayloadOrganization</key>
        <string>Apple Dev Self-Sign</string>
        <key>PayloadDisplayName</key>
        <string>获取设备UDID并领取证书</string>
        <key>PayloadVersion</key>
        <integer>1</integer>
        <key>PayloadUUID</key>
        <string>{{ .UUID }}</string>
        <key>PayloadIdentifier</key>
        <string>cn.niceaigc.appledev.cert</string>
        <key>PayloadDescription</key>
        <string>仅用于自动绑定设备UDID并生成专属自签证书</string>
        <key>PayloadType</key>
        <string>Profile Service</string>
    </dict>
</plist>`

// Entry 展示自助领证书入口页 (/cert)
func (cp CertPortal) Entry(c *gin.Context) {
	u, p := svc.ParseCertCredentials(c.Query("u"), c.Query("p"), c.Query("code"))
	c.HTML(http.StatusOK, "cert_entry.tmpl", gin.H{
		"Username": u,
		"Password": p,
		"ErrMsg":   strings.TrimSpace(c.Query("err")),
	})
}

// MobileConfig 校验后台「密钥管理」限次口令（或可选静态口令）后下发描述文件
func (cp CertPortal) MobileConfig(c *gin.Context) {
	var certSvc svc.CertPortal
	cp.MakeContext(c).MakeService(&certSvc.Service)

	u, p := svc.ParseCertCredentials(c.Query("u"), c.Query("p"), c.Query("code"))

	var (
		authKey  string
		username string
		isStatic bool
	)

	if u == "" && svc.ValidateStaticCertKey(p) {
		isStatic = true
	} else {
		key, ak, err := certSvc.VerifyManagedKey(u, p)
		if err != nil {
			c.Redirect(http.StatusFound, "/cert?u="+url.QueryEscape(u)+"&err="+url.QueryEscape(err.Error()))
			return
		}
		authKey = ak
		username = key.Username
	}

	token, err := svc.CreateUDIDToken(authKey, username, isStatic)
	if cp.HasErr(err) {
		return
	}
	payloadUUID := uuid.New().String()
	tmpl, err := template.New("certMobileConfig").Parse(certMobileConfigTemp)
	if cp.HasErr(err) {
		return
	}
	callbackURL := fmt.Sprintf("%s/api/v1/cert/udid/%s", conf.Server.URL, token)
	buf := bytes.NewBuffer(nil)
	if cp.HasErr(tmpl.Execute(buf, map[string]string{
		"URL":  callbackURL,
		"UUID": payloadUUID,
	})) {
		return
	}
	c.Header("Content-Type", "application/x-apple-aspen-config")
	c.Header("Content-Disposition", "attachment; filename=get-udid-cert.mobileconfig")
	_, _ = c.Writer.Write(sign.MobileConfig(buf.Bytes()))
}

// UDIDCallback Apple 描述文件回调：扣减一次口令次数、绑定 UDID、生成证书并重定向到结果页
func (cp CertPortal) UDIDCallback(c *gin.Context) {
	token := c.Param("token")
	entry, ok := svc.ConsumeUDIDToken(token)
	if !ok {
		c.String(http.StatusForbidden, "链接已失效或已使用，请重新返回入口页获取")
		return
	}

	var certSvc svc.CertPortal
	cp.MakeContext(c).MakeService(&certSvc.Service)

	body, err := ioutil.ReadAll(c.Request.Body)
	defer c.Request.Body.Close()
	if cp.HasErr(err) {
		return
	}
	udid := ipa.ParseUDID(body)
	if udid == "" {
		cp.Resp(http.StatusBadRequest, e.BindError, false)
		return
	}

	// 原子预扣 1 次可用次数；若后续 Apple API 失败则自动退回
	if !entry.IsStaticKey {
		if _, err := certSvc.ReserveManagedKey(entry.KeyAuthKey); err != nil {
			c.String(http.StatusForbidden, err.Error())
			return
		}
	}

	bundle, err := certSvc.ProvisionForUDID(udid)
	if err != nil {
		if !entry.IsStaticKey {
			certSvc.RefundManagedKey(entry.KeyAuthKey)
		}
		cp.HasErr(err)
		return
	}

	c.Redirect(
		http.StatusMovedPermanently,
		fmt.Sprintf("%s/api/v1/cert/result/%s", conf.Server.URL, bundle.BundleUUID),
	)
}

// Result 展示设备 UDID、Feather 一键安装与专属证书下载页
func (cp CertPortal) Result(c *gin.Context) {
	bundleUUID := c.Param("uuid")
	bundle, ok := svc.GetCertBundle(bundleUUID)
	if !ok {
		c.HTML(http.StatusOK, "err.tmpl", gin.H{
			"Msg": "证书下载链接已过期（有效期 30 分钟），请重新返回 /cert 获取。",
		})
		return
	}
	c.HTML(http.StatusOK, "cert_result.tmpl", gin.H{
		"BundleUUID":     bundle.BundleUUID,
		"UDID":           bundle.UDID,
		"P12Password":    bundle.P12Password,
		"HasFeather":     bundle.FeatherProfileUUID != "",
		"FeatherName":    bundle.FeatherName,
		"FeatherVersion": bundle.FeatherVersion,
		"P12URL":         fmt.Sprintf("%s/api/v1/cert/file/%s/p12", conf.Server.URL, bundle.BundleUUID),
		"ProvisionURL":   fmt.Sprintf("%s/api/v1/cert/file/%s/mobileprovision", conf.Server.URL, bundle.BundleUUID),
		"ZipURL":         fmt.Sprintf("%s/api/v1/cert/file/%s/zip", conf.Server.URL, bundle.BundleUUID),
		"StatusURL":      fmt.Sprintf("%s/api/v1/cert/status/%s", conf.Server.URL, bundle.BundleUUID),
		"ExpiresAt":      bundle.ExpiresAt.Format("15:04:05"),
	})
}

// Status 查询 Feather 异步签名进度
func (cp CertPortal) Status(c *gin.Context) {
	bundleUUID := c.Param("uuid")
	bundle, ok := svc.GetCertBundle(bundleUUID)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"status": "expired"})
		return
	}
	if bundle.FeatherProfileUUID == "" {
		c.JSON(http.StatusOK, gin.H{"status": "none"})
		return
	}
	done, ok := sign.DoneCache(bundle.FeatherProfileUUID)
	if !ok {
		c.JSON(http.StatusOK, gin.H{"status": "pending"})
		return
	}
	if !done.Success {
		c.JSON(http.StatusOK, gin.H{"status": "failed", "msg": done.Msg})
		return
	}
	plistURL := fmt.Sprintf("%s/api/v1/download/plist/%s", conf.Server.URL, bundle.FeatherProfileUUID)
	c.JSON(http.StatusOK, gin.H{
		"status":      "ready",
		"install_url": "itms-services://?action=download-manifest&url=" + plistURL,
		"name":        done.Name,
		"version":     done.Version,
	})
}

// DownloadFile 下载专属证书文件（p12 / mobileprovision / zip）
func (cp CertPortal) DownloadFile(c *gin.Context) {
	bundleUUID := c.Param("uuid")
	kind := c.Param("kind")
	bundle, ok := svc.GetCertBundle(bundleUUID)
	if !ok {
		c.String(http.StatusNotFound, "文件已过期，请重新返回 /cert 获取")
		return
	}
	switch kind {
	case "p12":
		c.Header("Content-Type", "application/x-pkcs12")
		c.Header("Content-Disposition", "attachment; filename=cert.p12")
		c.File(bundle.P12Path)
	case "mobileprovision":
		c.Header("Content-Type", "application/octet-stream")
		c.Header("Content-Disposition", "attachment; filename=profile.mobileprovision")
		c.File(bundle.ProvisionPath)
	case "zip":
		c.Header("Content-Type", "application/zip")
		c.Header("Content-Disposition", "attachment; filename=ios-cert-bundle.zip")
		c.File(bundle.ZipPath)
	default:
		c.String(http.StatusBadRequest, "不支持的文件类型")
	}
}

// AdminExport 管理员直接按 UDID 导出证书包（无需设备扫码）
func (cp CertPortal) AdminExport(c *gin.Context) {
	var certSvc svc.CertPortal
	cp.MakeContext(c).MakeService(&certSvc.Service)

	var body struct {
		UDID string `json:"udid" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		cp.Resp(http.StatusBadRequest, e.BindError, false)
		return
	}
	bundle, err := certSvc.ProvisionForUDID(body.UDID)
	if cp.HasErr(err) {
		return
	}
	cp.OK(gin.H{
		"bundle_uuid":   bundle.BundleUUID,
		"udid":          bundle.UDID,
		"p12_password":  bundle.P12Password,
		"result_url":    fmt.Sprintf("%s/api/v1/cert/result/%s", conf.Server.URL, bundle.BundleUUID),
		"p12_url":       fmt.Sprintf("%s/api/v1/cert/file/%s/p12", conf.Server.URL, bundle.BundleUUID),
		"provision_url": fmt.Sprintf("%s/api/v1/cert/file/%s/mobileprovision", conf.Server.URL, bundle.BundleUUID),
		"zip_url":       fmt.Sprintf("%s/api/v1/cert/file/%s/zip", conf.Server.URL, bundle.BundleUUID),
		"has_feather":   bundle.FeatherProfileUUID != "",
		"expires_at":    bundle.ExpiresAt,
	})
}
