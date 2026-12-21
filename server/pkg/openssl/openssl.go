package openssl

import (
	"fmt"
	"ipashare/pkg/tools"
	"os/exec"
)

const (
	bash                 = "/bin/bash"
	keyAndReqCSRConfPath = "KeyAndReqCSR.conf"
)

func GenKeyAndReqCSR(keyPath, csrPath string) error {
	err := tools.CmdClient.Command(bash, "-c",
		fmt.Sprintf("openssl genrsa -out %s 2048", keyPath),
	)
	if err != nil {
		return err
	}
	if !tools.PathIsExist(keyAndReqCSRConfPath) {
		err = tools.CreateFile(`[ req ]
prompt = no
distinguished_name = req_distinguished

[ req_distinguished ]
C = CN
O = ipaShare Company
CN = ipaShare`, keyAndReqCSRConfPath)
		if err != nil {
			return err
		}
	}
	return tools.CmdClient.Command(bash, "-c",
		fmt.Sprintf("openssl req -new -config %s -sha256 -key %s -out %s",
			keyAndReqCSRConfPath, keyPath, csrPath),
	)
}

func GenPEM(cerPath, pemPath string) error {
	return tools.CmdClient.Command(bash, "-c",
		fmt.Sprintf("openssl x509 -in %s -inform DER -outform PEM -out %s",
			cerPath, pemPath),
	)
}

// GenP12 将 key 与 pem 导出为兼容 iOS / Feather / ESign 的 PKCS#12 (.p12) 文件
func GenP12(keyPath, pemPath, p12Path, password string) error {
	cmd := exec.Command(
		"openssl", "pkcs12", "-export", "-legacy",
		"-inkey", keyPath,
		"-in", pemPath,
		"-out", p12Path,
		"-passout", "pass:"+password,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		// Fallback for OpenSSL 1.x which does not have -legacy flag
		cmdFallback := exec.Command(
			"openssl", "pkcs12", "-export",
			"-inkey", keyPath,
			"-in", pemPath,
			"-out", p12Path,
			"-passout", "pass:"+password,
		)
		if out2, err2 := cmdFallback.CombinedOutput(); err2 != nil {
			return fmt.Errorf("openssl pkcs12 failed: %v (%s) / fallback: %v (%s)", err, string(out), err2, string(out2))
		}
	}
	return nil
}
