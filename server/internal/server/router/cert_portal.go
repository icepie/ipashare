package router

import (
	"ipashare/internal/api"
	v1 "ipashare/internal/api/v1"
	"ipashare/internal/model"
	"ipashare/internal/server/middleware"
	"ipashare/pkg/log"

	"github.com/gin-gonic/gin"
)

func registerCertPortalPublicRouter(store *model.Store, r *gin.Engine) {
	cp := v1.CertPortal{
		Base: api.New(store, log.New("CertPortal").L()),
	}
	r.GET("/cert", cp.Entry)
}

func registerCertPortalRouter(store *model.Store, r *gin.RouterGroup) {
	cp := v1.CertPortal{
		Base: api.New(store, log.New("CertPortal").L()),
	}
	certR := r.Group("/cert")
	{
		certR.GET("", cp.Entry)
		certR.GET("mobileconfig", cp.MobileConfig)
		certR.POST("udid/:token", cp.UDIDCallback)
		certR.GET("result/:uuid", cp.Result)
		certR.GET("status/:uuid", cp.Status)
		certR.GET("file/:uuid/:kind", cp.DownloadFile)
		certR.POST("admin/export", middleware.JWT(), cp.AdminExport)
	}
}
