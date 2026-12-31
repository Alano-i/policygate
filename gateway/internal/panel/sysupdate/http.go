package sysupdate

import (
	"errors"
	"net/http"

	"policygate/gateway/internal/panel/api"
)

// Register 注册系统更新相关的受保护管理员 API 路由。
func (s *Service) Register(m *http.ServeMux) {
	api.Bind(m, "GET /api/system/update", s.handleGet)
	api.Bind(m, "POST /api/system/update/check", s.handleCheck)
	api.Bind(m, "PUT /api/system/update/settings", s.handleSettings)
	api.Bind(m, "POST /api/system/update/apply", s.handleApply)
	api.Bind(m, "POST /api/system/update/rollback", s.handleRollback)
	api.Bind(m, "POST /api/system/kernel/check", s.handleKernelCheck)
	api.Bind(m, "POST /api/system/kernel/apply", s.handleKernelApply)
	api.Bind(m, "POST /api/system/kernel/rollback", s.handleKernelRollback)
}

func (s *Service) handleGet(_ *http.Request, _ api.M) (api.M, *api.Failure) {
	return s.View(), nil
}

func (s *Service) handleCheck(r *http.Request, _ api.M) (api.M, *api.Failure) {
	_, err := s.CheckNow(r.Context())
	if s.isKernelEnabled() {
		_, _ = s.CheckKernelNow(r.Context())
	}
	if err != nil {
		return api.Fail(http.StatusBadGateway, err.Error())
	}
	return s.View(), nil
}

func (s *Service) handleSettings(_ *http.Request, body api.M) (api.M, *api.Failure) {
	raw, ok := body["auto_update"]
	if !ok {
		return api.Bad("缺少 auto_update 字段")
	}
	val, ok := raw.(bool)
	if !ok {
		return api.Bad("auto_update 必须为布尔值")
	}
	view, err := s.UpdateSettings(val)
	if err != nil {
		return api.Fail(http.StatusInternalServerError, err.Error())
	}
	return view, nil
}

func (s *Service) handleApply(_ *http.Request, body api.M) (api.M, *api.Failure) {
	version := ""
	if raw, ok := body["version"]; ok {
		var valid bool
		version, valid = raw.(string)
		if !valid {
			return api.Bad("version 必须为字符串")
		}
	}
	task, err := s.StartUpgrade(version, "manual")
	if err != nil {
		if errors.Is(err, ErrInvalidRequest) {
			return api.Bad(err.Error())
		}
		return api.Fail(http.StatusConflict, err.Error())
	}
	view := s.View()
	view["task"] = task
	return view, nil
}

func (s *Service) handleRollback(_ *http.Request, body api.M) (api.M, *api.Failure) {
	snapshotID := ""
	if raw, ok := body["snapshot_id"]; ok {
		var valid bool
		snapshotID, valid = raw.(string)
		if !valid {
			return api.Bad("snapshot_id 必须为字符串")
		}
	}
	task, err := s.StartRollback(snapshotID)
	if err != nil {
		if errors.Is(err, ErrInvalidRequest) {
			return api.Bad(err.Error())
		}
		return api.Fail(http.StatusConflict, err.Error())
	}
	view := s.View()
	view["task"] = task
	return view, nil
}

func (s *Service) handleKernelCheck(r *http.Request, _ api.M) (api.M, *api.Failure) {
	view, err := s.CheckKernelNow(r.Context())
	if err != nil {
		if errors.Is(err, ErrInvalidRequest) {
			return api.Bad(err.Error())
		}
		return api.Fail(http.StatusBadGateway, err.Error())
	}
	return view, nil
}

func (s *Service) handleKernelApply(_ *http.Request, body api.M) (api.M, *api.Failure) {
	version := ""
	if raw, ok := body["version"]; ok {
		var valid bool
		version, valid = raw.(string)
		if !valid {
			return api.Bad("version 必须为字符串")
		}
	}
	task, err := s.StartKernelUpgrade(version)
	if err != nil {
		if errors.Is(err, ErrInvalidRequest) {
			return api.Bad(err.Error())
		}
		return api.Fail(http.StatusConflict, err.Error())
	}
	view := s.View()
	view["task"] = task
	return view, nil
}

func (s *Service) handleKernelRollback(_ *http.Request, body api.M) (api.M, *api.Failure) {
	version := ""
	if raw, ok := body["version"]; ok {
		var valid bool
		version, valid = raw.(string)
		if !valid {
			return api.Bad("version 必须为字符串")
		}
	}
	task, err := s.StartKernelRollback(version)
	if err != nil {
		if errors.Is(err, ErrInvalidRequest) {
			return api.Bad(err.Error())
		}
		return api.Fail(http.StatusConflict, err.Error())
	}
	view := s.View()
	view["task"] = task
	return view, nil
}
