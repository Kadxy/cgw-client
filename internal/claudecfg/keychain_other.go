//go:build !darwin

package claudecfg

import "context"

func detectMacKeychainCreds(_ context.Context, _, _ string) (bool, string) {
	return false, ""
}

func cleanupMacKeychainDummyIfNeeded(_ context.Context, _, _, _ string) {}

func invalidateMacKeychainCache() {}
