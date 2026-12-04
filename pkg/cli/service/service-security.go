package service

import "os"

func darwinServiceOwnershipAndModeSecure(uid, gid uint32, mode, forbidden os.FileMode, requireWheel bool) bool {
	if uid != 0 || mode.Perm()&forbidden != 0 {
		return false
	}
	// With no group/other access at all, an existing object's group cannot
	// grant access. In particular root:admin 0700 directories are safe without
	// changing their ownership or widening their permissions.
	return !requireWheel || gid == 0 || mode.Perm()&0077 == 0
}
