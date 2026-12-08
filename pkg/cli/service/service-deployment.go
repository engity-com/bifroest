package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The file transaction is independent of launchd so rollback can be tested
// without root privileges or an actual service on any build platform.
type darwinServiceDeployment struct {
	files         []darwinServiceDeploymentFile
	finished      bool
	enabledBefore *bool
}

type darwinServiceDeploymentFile struct {
	target string
	// An empty staged path explicitly removes the target. Its backup remains
	// available until commit, just like a replaced registration or marker.
	staged      string
	backup      string
	hadOriginal bool
	installed   bool
}

func (this *darwinServiceDeployment) replace() error {
	for i := range this.files {
		file := &this.files[i]
		if _, err := os.Lstat(file.target); err == nil {
			backup, err := reserveDarwinServiceFilename(file.target, ".previous.*")
			if err != nil {
				return err
			}
			file.backup = backup
			if err := os.Rename(file.target, file.backup); err != nil {
				return err
			}
			file.hadOriginal = true
		} else if !os.IsNotExist(err) {
			return err
		}
		if file.staged != "" {
			if err := os.Rename(file.staged, file.target); err != nil {
				return err
			}
			file.installed = true
		}
	}
	return nil
}

func (this *darwinServiceDeployment) restoreFiles() error {
	var failures []string
	for i := len(this.files) - 1; i >= 0; i-- {
		file := &this.files[i]
		if file.installed {
			if err := os.Remove(file.target); err != nil && !os.IsNotExist(err) {
				failures = append(failures, err.Error())
			}
		}
		if file.hadOriginal {
			if err := os.Rename(file.backup, file.target); err != nil {
				failures = append(failures, err.Error())
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func (this *darwinServiceDeployment) commit() {
	this.finished = true
	for i := range this.files {
		if backup := this.files[i].backup; backup != "" {
			_ = os.Remove(backup)
		}
	}
}

func reserveDarwinServiceFilename(target, suffix string) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(target), filepath.Base(target)+suffix)
	if err != nil {
		return "", err
	}
	filename := file.Name()
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(filename); err != nil {
		return "", err
	}
	return filename, nil
}
