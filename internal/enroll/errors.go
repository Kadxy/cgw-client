package enroll

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Sentinel errors for enrollment and gateway runtime failures.
var (
	ErrMissingControlURL      = errors.New("enroll: control plane url is required")
	ErrInvalidCode            = errors.New("enroll: invalid enroll code")
	ErrCodeExpired            = errors.New("enroll: enroll code expired")
	ErrCodeConsumed           = errors.New("enroll: enroll code already used or revoked")
	ErrProfileRevoked         = errors.New("enroll: profile suspended or revoked")
	ErrProfileExpired         = errors.New("enroll: profile expired")
	ErrCredentialNotReady     = errors.New("enroll: assigned oauth credential not active")
	ErrNodeNotReady           = errors.New("enroll: assigned node not ready")
	ErrRateLimited            = errors.New("enroll: rate limited")
	ErrGatewayUnavailable     = errors.New("enroll: gateway unavailable")
	ErrInvalidResponse        = errors.New("enroll: invalid server response")
	ErrIPLeaseConflict        = errors.New("enroll: ip lease active on another network")
	ErrTLSFingerprintMismatch = errors.New("enroll: tls fingerprint mismatch")
)

// APIError captures a non-200 HTTP response from the control plane or gateway node.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Sentinel   error
}

// Error formats the APIError with lowercase phrasing suitable for wrapping.
func (e *APIError) Error() string {
	if e == nil {
		return "enroll: nil api error"
	}
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		return fmt.Sprintf("enroll: http %d", e.StatusCode)
	}
	return fmt.Sprintf("enroll: http %d: %s", e.StatusCode, strings.ToLower(msg))
}

// Unwrap returns the underlying sentinel error for errors.Is matching.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Sentinel
}

func mapEnrollHTTPError(statusCode int, serverMsg string) *APIError {
	msg := strings.TrimSpace(serverMsg)
	lower := strings.ToLower(msg)

	var sentinel error
	switch statusCode {
	case http.StatusBadRequest, http.StatusUnauthorized:
		sentinel = ErrInvalidCode
	case http.StatusForbidden, http.StatusNotFound:
		sentinel = ErrProfileRevoked
	case http.StatusConflict:
		switch {
		case strings.Contains(lower, "credential"):
			sentinel = ErrCredentialNotReady
		case strings.Contains(lower, "node") || strings.Contains(lower, "ipv4"):
			sentinel = ErrNodeNotReady
		default:
			sentinel = ErrCodeConsumed
		}
	case http.StatusGone:
		if strings.Contains(lower, "profile") {
			sentinel = ErrProfileExpired
		} else {
			sentinel = ErrCodeExpired
		}
	case http.StatusTooManyRequests:
		sentinel = ErrRateLimited
	default:
		if statusCode >= http.StatusInternalServerError {
			sentinel = ErrGatewayUnavailable
		}
	}

	return &APIError{
		StatusCode: statusCode,
		Message:    msg,
		Sentinel:   sentinel,
	}
}

// FriendlyError translates enrollment, proxy, storage, and network errors into concise
// Chinese customer-facing messages without internal technical jargon.
func FriendlyError(err error) string {
	if err == nil {
		return ""
	}

	if msg := friendlySentinelError(err); msg != "" {
		return msg
	}

	if apiErr, ok := errors.AsType[*APIError](err); ok {
		if msg := friendlyAPIError(apiErr); msg != "" {
			return msg
		}
	}

	return FriendlyErrorMessage(err.Error())
}

func friendlySentinelError(err error) string {
	switch {
	case errors.Is(err, ErrMissingControlURL):
		return "未配置控制面地址，请通过 --url 或环境变量 CGW_CONTROL_URL 指定网关地址"
	case errors.Is(err, ErrInvalidCode):
		return "激活码无效，请核对后重试"
	case errors.Is(err, ErrCodeExpired):
		return "激活码已过期，请联系管理员重新签发"
	case errors.Is(err, ErrCodeConsumed):
		return "激活码已被使用或失效，请获取新的激活码"
	case errors.Is(err, ErrProfileRevoked):
		return "当前席位已停用或撤销，请联系管理员"
	case errors.Is(err, ErrProfileExpired):
		return "当前席位已到期，请联系管理员续期"
	case errors.Is(err, ErrCredentialNotReady):
		return "上游账号尚未就绪，请联系管理员检查"
	case errors.Is(err, ErrNodeNotReady):
		return "网关节点尚未就绪，请稍后再试"
	case errors.Is(err, ErrIPLeaseConflict):
		return "当前席位正在其他网络使用中，请稍后重试或联系管理员释放租约"
	case errors.Is(err, ErrTLSFingerprintMismatch):
		return "客户端 TLS 指纹校验未通过，请升级 Claude Code 或联系管理员"
	case errors.Is(err, ErrRateLimited):
		return "尝试过于频繁，请稍后再试"
	case errors.Is(err, ErrGatewayUnavailable):
		return "网关服务暂时不可用，请稍后重试"
	case errors.Is(err, ErrInvalidResponse):
		return "网关返回数据异常，请稍后重试"
	default:
		return ""
	}
}

func friendlyAPIError(apiErr *APIError) string {
	if apiErr == nil {
		return ""
	}
	lower := strings.ToLower(apiErr.Code + " " + apiErr.Message)
	switch apiErr.StatusCode {
	case http.StatusForbidden:
		switch {
		case strings.Contains(lower, "bound_os"):
			return "当前操作系统与席位绑定不符，请联系管理员重置"
		case strings.Contains(lower, "device_id"):
			return "设备标识校验未通过，请重新激活客户端"
		default:
			return "访问被网关拒绝，请检查席位状态或证书是否已撤销"
		}
	case http.StatusTooManyRequests:
		switch {
		case strings.Contains(lower, "ip_lease") || strings.Contains(lower, "ip lease"):
			return "当前席位正在其他网络使用中，请稍后重试或联系管理员释放租约"
		case strings.Contains(lower, "concurrency"):
			return "并发请求数已达上限，请稍后再试"
		default:
			return "请求过于频繁，请稍后再试"
		}
	case http.StatusServiceUnavailable:
		if strings.Contains(lower, "tls_fingerprint") || strings.Contains(lower, "fingerprint") {
			return "客户端 TLS 指纹校验未通过，请升级 Claude Code 或联系管理员"
		}
		return "网关服务暂时不可用，请稍后重试"
	default:
		return ""
	}
}

// FriendlyErrorMessage maps a raw error string into a concise Chinese user-facing message.
func FriendlyErrorMessage(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)

	switch {
	case strings.Contains(lower, "ip_lease_active"),
		strings.Contains(lower, "ip_lease_exceeded"),
		strings.Contains(lower, "ip lease"):
		return "当前席位正在其他网络使用中，请稍后重试或联系管理员释放租约"

	case strings.Contains(lower, "tls_fingerprint_mismatch"),
		(strings.Contains(lower, "503") && strings.Contains(lower, "fingerprint")):
		return "客户端 TLS 指纹校验未通过，请升级 Claude Code 或联系管理员"

	case strings.Contains(lower, "bound_os_mismatch"):
		return "当前操作系统与席位绑定不符，请联系管理员重置"

	case strings.Contains(lower, "device_id_mismatch"):
		return "设备标识校验未通过，请重新激活客户端"

	case strings.Contains(lower, "concurrency_limit"):
		return "并发请求数已达上限，请稍后再试"

	case strings.Contains(lower, "too many enrollment attempts"),
		strings.Contains(lower, "too many requests"),
		strings.Contains(lower, "http 429"):
		return "请求过于频繁，请稍后再试"

	case strings.Contains(lower, "control plane url is required"):
		return "未配置控制面地址，请通过 --url 或环境变量 CGW_CONTROL_URL 指定网关地址"

	case strings.Contains(lower, "already used"),
		strings.Contains(lower, "code_already_used"):
		return "激活码已被使用或失效，请获取新的激活码"

	case strings.Contains(lower, "code expired"),
		strings.Contains(lower, "enroll code expired"):
		return "激活码已过期，请联系管理员重新签发"

	case strings.Contains(lower, "profile has expired"),
		strings.Contains(lower, "profile expired"):
		return "当前席位已到期，请联系管理员续期"

	case strings.Contains(lower, "invalid enroll code"),
		strings.Contains(lower, "invalid_code"),
		strings.Contains(lower, "code is required"):
		return "激活码无效，请核对后重试"

	case strings.Contains(lower, "profile_revoked"),
		strings.Contains(lower, "suspended or revoked"),
		strings.Contains(lower, "bad certificate"),
		strings.Contains(lower, "unknown authority"):
		return "设备证书或席位已失效，请重新获取激活码"

	case strings.Contains(lower, "http 403"),
		strings.Contains(lower, "forbidden"):
		return "访问被网关拒绝，请检查席位状态"

	case strings.Contains(lower, "http 503"),
		strings.Contains(lower, "service unavailable"):
		return "网关服务暂时不可用，请稍后重试"

	case strings.Contains(lower, "cannot decrypt profile"),
		strings.Contains(lower, "sealed to another host"):
		return "本地凭证已失效或来自其他设备，请重新接入"

	case strings.Contains(lower, "x509:"),
		strings.Contains(lower, "tls:"):
		return "安全连接校验失败"

	case strings.Contains(lower, "timeout"),
		strings.Contains(lower, "deadline exceeded"),
		strings.Contains(lower, "connection refused"),
		strings.Contains(lower, "no such host"),
		strings.Contains(lower, "network is unreachable"),
		strings.Contains(lower, "host is down"),
		strings.Contains(lower, "dial tcp"),
		strings.Contains(lower, "eof"):
		return "无法连接网关服务器，请检查网络连接"

	case strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "access is denied"):
		return "本地配置目录无读写权限"
	}

	for _, r := range trimmed {
		if r >= 0x4e00 && r <= 0x9fff {
			if len([]rune(trimmed)) <= 48 {
				return trimmed
			}
			break
		}
	}

	return "操作失败"
}
