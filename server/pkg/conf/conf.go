package conf

import (
	"ipashare/pkg/tools"
	"strings"

	"github.com/fsnotify/fsnotify"
	"github.com/spf13/viper"
)

type config struct {
	Server server `mapstructure:"SERVER"`
	Log    log    `mapstructure:"LOG"`
	Mysql  mysql  `mapstructure:"MYSQL"`
}

type server struct {
	URL          string `mapstructure:"URL"`
	CertType     string `mapstructure:"CERTTYPE"`
	CertKey      string `mapstructure:"CERTKEY"`
	P12Password  string `mapstructure:"P12PASSWORD"`
	FeatherUUID  string `mapstructure:"FEATHERUUID"`
	MaxJob       int    `mapstructure:"MAXJOB"`
	CleanOldData int    `mapstructure:"CLEANOLDDATA"`
	RunMode      string `mapstructure:"RUNMODE"`
	ReadTimeout  int    `mapstructure:"READTIMEOUT"`
	WriteTimeout int    `mapstructure:"WRITETIMEOUT"`
	HttpPort     int    `mapstructure:"HTTPPORT"`
	TLS          bool   `mapstructure:"TLS"`
	AutoTLS      bool   `mapstructure:"AUTOTLS"`
	ACMEEmail    string `mapstructure:"ACMEEMAIL"`
	Crt          string `mapstructure:"CRT"`
	Key          string `mapstructure:"KEY"`
}

type log struct {
	Level string `mapstructure:"LEVEL"`
}

type mysql struct {
	Enable      bool   `mapstructure:"ENABLE"`
	Dsn         string `mapstructure:"DSN"`
	MaxIdle     int    `mapstructure:"MAXIDLE"`
	MaxOpen     int    `mapstructure:"MAXOPEN"`
	MaxLifetime int    `mapstructure:"MAXLIFETIME"`
}

type apple struct {
	AppleDeveloperPath string
	UploadFilePath     string
	TemporaryFilePath  string
}

var (
	Server server
	Log    log
	Mysql  mysql
	Apple  = apple{
		AppleDeveloperPath: "data/apple_developer/",
		UploadFilePath:     "data/upload_file_path/",
		TemporaryFilePath:  "data/temporary_file_path/",
	}
	Path string
)

// Setup 配置文件设置
func Setup() {
	if Path != "" {
		viper.SetConfigFile(Path)
	} else {
		viper.AddConfigPath("conf")
		viper.SetConfigName("default")
	}
	viper.SetConfigType("yaml")
	viper.AutomaticEnv()
	replacer := strings.NewReplacer(".", "_")
	viper.SetEnvKeyReplacer(replacer)
	if err := viper.ReadInConfig(); err != nil {
		panic(err)
	}
	if err := setConfig(); err != nil {
		panic(err)
	}
	mkdir([]string{Apple.AppleDeveloperPath, Apple.UploadFilePath, Apple.TemporaryFilePath})
}

func mkdir(paths []string) {
	for _, path := range paths {
		err := tools.MkdirAll(path)
		if err != nil {
			panic(err)
		}
	}
}

// Reset 配置文件重设
func Reset() error {
	return setConfig()
}

// OnChange 配置文件热加载回调
func OnChange(run func()) {
	viper.OnConfigChange(func(in fsnotify.Event) { run() })
	viper.WatchConfig()
}

// setConfig 构造配置文件到结构体对象上
func setConfig() error {
	var config config
	if err := viper.Unmarshal(&config); err != nil {
		return err
	}
	Server = config.Server
	Log = config.Log
	Mysql = config.Mysql
	return nil
}

// IsDistribution 是否使用 iOS Distribution (Ad Hoc) 证书模式
func (s server) IsDistribution() bool {
	return !strings.EqualFold(strings.TrimSpace(s.CertType), "IOS_DEVELOPMENT")
}

// EffectiveCertType 返回实际向 Apple API 申请的证书类型
func (s server) EffectiveCertType() string {
	if s.IsDistribution() {
		return "IOS_DISTRIBUTION"
	}
	return "IOS_DEVELOPMENT"
}

// EffectiveProfileType 返回实际向 Apple API 申请的描述文件类型
func (s server) EffectiveProfileType() string {
	if s.IsDistribution() {
		return "IOS_APP_ADHOC"
	}
	return "IOS_APP_DEVELOPMENT"
}

// MaxCertCount 返回当前证书类型在 Apple 个人开发者账号下的上限
func (s server) MaxCertCount() int {
	if s.IsDistribution() {
		return 3
	}
	return 2
}

// EffectiveP12Password 返回导出的 .p12 证书密码（默认 "1"）
func (s server) EffectiveP12Password() string {
	pw := strings.TrimSpace(s.P12Password)
	if pw == "" {
		return "1"
	}
	return pw
}
