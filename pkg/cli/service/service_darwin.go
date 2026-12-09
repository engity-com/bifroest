//go:build darwin

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	gos "os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	cli "github.com/echocat/cli4g"

	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/sys"
)

const (
	darwinServiceLabel              = "com.engity.bifroest"
	darwinServicePlist              = "/Library/LaunchDaemons/" + darwinServiceLabel + ".plist"
	darwinServiceBinary             = "/Library/PrivilegedHelperTools/" + darwinServiceLabel
	darwinServiceStateDirectory     = "/Library/Application Support/Engity/Bifroest"
	darwinServiceLogDirectory       = "/Library/Logs/Engity/Bifroest"
	darwinServiceSystemTarget       = "system/" + darwinServiceLabel
	darwinServiceExecutablePath     = "/usr/bin:/bin:/usr/sbin:/sbin"
	darwinServiceStandardOutputPath = darwinServiceLogDirectory + "/stdout.log"
	darwinServiceStandardErrorPath  = darwinServiceLogDirectory + "/stderr.log"
	darwinServiceConfigurationRef   = darwinServiceStateDirectory + "/service-configuration"
	darwinServiceLockPath           = "/Library/PrivilegedHelperTools/." + darwinServiceLabel + ".lock"
	darwinServiceLaunchctl          = "/bin/launchctl"
	darwinServicePlutil             = "/usr/bin/plutil"
	darwinServiceLs                 = "/bin/ls"
)

type darwinService struct{}

// launchd activation state is separate from the portable file transaction.
type darwinServiceRegistration struct {
	darwinServiceDeployment
	enabledBefore *bool
}

type opts struct {
}

type installOpts struct {
	configuration.StrOpts
	common.ServiceRunOptions
	setupOptions
	Start   bool `flag:"start" default:"true" description:"If enabled, the service will be started afterwards, automatically."`
	Enabled bool `flag:"enabled" default:"true" description:"Enable automatic startup independently of immediate startup."`
}

func CreateCommands(_ sys.Version) []cli.CommandRequirementLike {
	return []cli.CommandRequirementLike{
		cli.NewSimpleCommand("service").
			WithProfiles(common.ProfileExecutable).
			WithCommand(cli.NewCommand[installOpts]("install", "Installs the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(ctx context.Context, o installOpts) error {
					if o.PrepareEnvironment {
						return installPreparedDarwinPackageService(o.Start, o.Enabled)
					}
					c, err := o.GetAbsoluteConfiguration()
					if err != nil {
						return err
					}
					return (darwinService{}).install(c, o.Start, o.Enabled, o.ServiceRunOptions)
				}),
			).
			WithCommand(cli.NewCommand[opts]("remove", "Removes the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(context.Context, opts) error {
					return (darwinService{}).remove()
				}),
			).
			WithCommand(cli.NewCommand[opts]("start", "Starts the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(context.Context, opts) error {
					return (darwinService{}).start()
				}),
			).
			WithCommand(cli.NewCommand[opts]("stop", "Stops the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(context.Context, opts) error {
					return (darwinService{}).stop()
				}),
			).
			WithCommand(cli.NewCommand[opts]("enable", "Enables automatic startup without starting the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(ctx context.Context, _ opts) error { return (darwinService{}).setEnabled(ctx, true) }),
			).
			WithCommand(cli.NewCommand[opts]("disable", "Disables automatic startup without stopping the service.").
				WithProfiles(common.ProfileExecutable).
				WithHandler(func(ctx context.Context, _ opts) error { return (darwinService{}).setEnabled(ctx, false) }),
			),
	}
}

func (darwinService) install(conf string, start, enabled bool, options ...common.ServiceRunOptions) error {
	return (darwinService{}).installWithActivation(conf, start, enabled, darwinServiceExplicitInstall, options...)
}

func (darwinService) installWithMode(conf string, start bool, mode darwinServiceInstallMode, options ...common.ServiceRunOptions) error {
	return (darwinService{}).installWithActivation(conf, start, true, mode, options...)
}

func (darwinService) installWithActivation(conf string, start, enabled bool, mode darwinServiceInstallMode, options ...common.ServiceRunOptions) error {
	if err := requireDarwinServiceRoot(); err != nil {
		return err
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	marked, err := darwinPackageServiceMarked()
	if err != nil {
		return err
	}
	_, err = gos.Lstat(darwinServicePlist)
	if err != nil && !gos.IsNotExist(err) {
		return err
	}
	action, err := planDarwinServiceInstall(mode, marked, err == nil)
	if err != nil {
		return err
	}
	switch action {
	case darwinServiceInstallActionSkip:
		return nil
	case darwinServiceInstallActionForgetStaleMarker:
		// Repair old/incomplete removals rather than recreating a service that
		// the administrator already removed. Marker validation happened above.
		return gos.Remove(darwinPackageMarker)
	}
	if mode == darwinServicePackageRefresh {
		conf, err = installedDarwinServiceConfiguration()
		if err != nil {
			return err
		}
		start, err = darwinServiceLoaded()
		if err != nil {
			return err
		}
		current, err := darwinInstalledRunOptions()
		if err != nil {
			return err
		}
		options = []common.ServiceRunOptions{current}
		enabled, err = darwinServiceEnabledContext(context.Background())
		if err != nil {
			return err
		}
	}
	return (darwinService{}).installLocked(conf, start, enabled, mode, marked, options...)
}

// installLocked includes the package association in the same deployment as the
// executable, plist and configuration reference. Call only with the service lock.
func (darwinService) installLocked(conf string, start, enabled bool, mode darwinServiceInstallMode, marked bool, options ...common.ServiceRunOptions) error {
	sourceBinaryPath, err := gos.Executable()
	if err != nil {
		return fmt.Errorf("cannot resolve own executable: %w", err)
	}
	sourceBinaryPath, err = filepath.EvalSymlinks(sourceBinaryPath)
	if err != nil {
		return err
	}
	packageBinary := filepath.Join(darwinPackageDirectory, "bifroest")
	managed := darwinServiceUsesPackageSource(sourceBinaryPath, packageBinary, darwinServiceBinary, marked)
	if sourceBinaryPath == packageBinary {
		if err := validateDarwinPackageServiceSource(); err != nil {
			return err
		}
	}
	if mode != darwinServiceExplicitInstall && !managed {
		return fmt.Errorf("package service installation requires the installed PKG executable")
	}
	sourceBinary, err := openDarwinServiceBinary(sourceBinaryPath)
	if err != nil {
		return err
	}
	defer func() { _ = sourceBinary.Close() }()
	for _, directory := range []struct {
		path string
		mode gos.FileMode
	}{
		{filepath.Dir(darwinServiceBinary), 0755},
		{darwinServiceStateDirectory, 0750},
		{darwinServiceLogDirectory, 0710},
	} {
		if err := ensureSecureDarwinServiceDirectory(directory.path, directory.mode); err != nil {
			return err
		}
	}
	if err := validateDarwinServiceConfiguration(conf); err != nil {
		return err
	}
	stagedBinary, err := stageDarwinServiceReader(sourceBinary, darwinServiceBinary, 0755)
	if err != nil {
		return err
	}
	defer func() { _ = gos.Remove(stagedBinary) }()
	stagedPlist, err := stageDarwinServiceBytes(darwinServicePlistContents(conf, options...), darwinServicePlist, 0644)
	if err != nil {
		return err
	}
	defer func() { _ = gos.Remove(stagedPlist) }()
	encodedConfigurationFilename, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	stagedConfigurationRef, err := stageDarwinServiceBytes(append(encodedConfigurationFilename, '\n'), darwinServiceConfigurationRef, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = gos.Remove(stagedConfigurationRef) }()
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	if _, err := runDarwinServiceCommandContext(ctx, darwinServicePlutil, "-lint", stagedPlist); err != nil {
		return err
	}

	wasLoaded, err := darwinServiceLoadedContext(ctx)
	if err != nil {
		return err
	}
	wasEnabled, err := darwinServiceEnabledContext(ctx)
	if err != nil {
		return err
	}
	deployment := darwinServiceRegistration{
		enabledBefore: &wasEnabled,
		darwinServiceDeployment: darwinServiceDeployment{
			files: []darwinServiceDeploymentFile{
				{target: darwinServiceBinary, staged: stagedBinary},
				{target: darwinServicePlist, staged: stagedPlist},
				{target: darwinServiceConfigurationRef, staged: stagedConfigurationRef},
			},
		},
	}
	if managed {
		marker, err := stageDarwinServiceBytes([]byte(darwinPackageMarkerContents), darwinPackageMarker, 0600)
		if err != nil {
			return err
		}
		defer func() { _ = gos.Remove(marker) }()
		deployment.files = append(deployment.files, darwinServiceDeploymentFile{target: darwinPackageMarker, staged: marker})
	} else if marked {
		// An explicit installation from outside the PKG takes ownership as a
		// manual service. A later PKG update must not overwrite that choice.
		deployment.files = append(deployment.files, darwinServiceDeploymentFile{target: darwinPackageMarker})
	}
	committed := false
	defer func() {
		if !committed {
			_ = deployment.rollback(wasLoaded)
		}
	}()
	if err := stopDarwinServiceContext(ctx); err != nil {
		return deployment.fail(err, wasLoaded)
	}
	if err := deployment.replace(); err != nil {
		return deployment.fail(err, wasLoaded)
	}
	if err := ctx.Err(); err != nil {
		return deployment.fail(fmt.Errorf("service installation interrupted: %w", err), wasLoaded)
	}
	if start {
		if err := setDarwinServiceEnabledContext(ctx, enabled); err != nil {
			return deployment.fail(err, wasLoaded)
		}
		if err := startDarwinServiceContext(ctx, conf); err != nil {
			return deployment.fail(err, wasLoaded)
		}
	} else if err := setDarwinServiceEnabledContext(ctx, enabled); err != nil {
		return deployment.fail(err, wasLoaded)
	}
	if err := ctx.Err(); err != nil {
		return deployment.fail(fmt.Errorf("service installation interrupted: %w", err), wasLoaded)
	}
	stopSignals()
	deployment.commit()
	committed = true
	return nil
}

func (darwinService) remove() error {
	if err := requireDarwinServiceRoot(); err != nil {
		return err
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	return (darwinService{}).removeLocked()
}

// removeLocked is shared by the public command and the package uninstaller.
// Call only as root with the service lock held.
func (darwinService) removeLocked() error {
	marked, err := darwinPackageServiceMarked()
	if err != nil {
		return err
	}
	loaded, err := darwinServiceLoaded()
	if err != nil {
		return err
	}
	deployment := darwinServiceRegistration{
		darwinServiceDeployment: darwinServiceDeployment{
			files: []darwinServiceDeploymentFile{
				{target: darwinServicePlist},
				{target: darwinServiceBinary},
			},
		},
	}
	if marked {
		deployment.files = append(deployment.files, darwinServiceDeploymentFile{target: darwinPackageMarker})
	}
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	defer func() { _ = deployment.rollback(loaded) }()
	if err := stopDarwinServiceContext(ctx); err != nil {
		return deployment.fail(err, loaded)
	}
	if err := deployment.replace(); err != nil {
		return deployment.fail(err, loaded)
	}
	if err := ctx.Err(); err != nil {
		return deployment.fail(fmt.Errorf("service removal interrupted: %w", err), loaded)
	}
	stopSignals()
	deployment.commit()
	fmt.Fprintf(gos.Stdout, "Preserved configuration and state in %s\n", darwinServiceStateDirectory)
	fmt.Fprintf(gos.Stdout, "Preserved logs in %s\n", darwinServiceLogDirectory)
	return nil
}

func (darwinService) start() error {
	if err := requireDarwinServiceRoot(); err != nil {
		return err
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	configurationFilename, err := installedDarwinServiceConfiguration()
	if err != nil {
		return err
	}
	return startDarwinService(configurationFilename)
}

func startDarwinService(configurationFilename string) error {
	return startDarwinServiceContext(context.Background(), configurationFilename)
}

func startDarwinServiceContext(ctx context.Context, configurationFilename string) error {
	if err := validateDarwinServiceConfiguration(configurationFilename); err != nil {
		return err
	}
	enabled, err := darwinServiceEnabledContext(ctx)
	if err != nil {
		return err
	}
	return startWithLaunchdPolicy(enabled, func(value bool) error {
		restore := ctx
		if !value {
			var cancel context.CancelFunc
			restore, cancel = context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer cancel()
		}
		return setDarwinServiceEnabledContext(restore, value)
	}, func() error {
		loaded, err := darwinServiceLoadedContext(ctx)
		if err != nil {
			return err
		}
		if loaded {
			_, err = runDarwinServiceCommandContext(ctx, darwinServiceLaunchctl, "kickstart", darwinServiceSystemTarget)
		} else {
			_, err = runDarwinServiceCommandContext(ctx, darwinServiceLaunchctl, "bootstrap", "system", darwinServicePlist)
		}
		return err
	})
}

func darwinServiceEnabledContext(ctx context.Context) (bool, error) {
	output, err := runDarwinServiceCommandContext(ctx, darwinServiceLaunchctl, "print-disabled", "system")
	if err != nil {
		return false, err
	}
	return parseLaunchdEnabled(output, darwinServiceLabel)
}

func setDarwinServiceEnabledContext(ctx context.Context, enabled bool) error {
	action := "disable"
	if enabled {
		action = "enable"
	}
	_, err := runDarwinServiceCommandContext(ctx, darwinServiceLaunchctl, action, darwinServiceSystemTarget)
	return err
}

func (darwinService) setEnabled(ctx context.Context, enabled bool) error {
	if err := requireDarwinServiceRoot(); err != nil {
		return err
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	if err := validateDarwinServicePathAncestors(filepath.Dir(darwinServicePlist)); err != nil {
		return err
	}
	info, err := gos.Lstat(darwinServicePlist)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("installed service plist is not a regular file")
	}
	if err := validateDarwinServiceOwnershipAndMode(darwinServicePlist, info, 0022); err != nil {
		return err
	}
	if enabled {
		configuration, err := installedDarwinServiceConfiguration()
		if err != nil {
			return err
		}
		if err := validateDarwinServiceConfiguration(configuration); err != nil {
			return err
		}
	}
	return setDarwinServiceEnabledContext(ctx, enabled)
}

func (darwinService) stop() error {
	if err := requireDarwinServiceRoot(); err != nil {
		return err
	}
	lock, err := acquireDarwinServiceLock()
	if err != nil {
		return err
	}
	defer lock.release()
	return stopDarwinService()
}

func stopDarwinService() error {
	return stopDarwinServiceContext(context.Background())
}

func stopDarwinServiceContext(ctx context.Context) error {
	loaded, err := darwinServiceLoadedContext(ctx)
	if err != nil || !loaded {
		return err
	}
	_, err = runDarwinServiceCommandContext(ctx, darwinServiceLaunchctl, "bootout", darwinServiceSystemTarget)
	return err
}

func requireDarwinServiceRoot() error {
	if gos.Geteuid() != 0 {
		return fmt.Errorf("bifröst service management must run as root")
	}
	return nil
}

func openDarwinServiceBinary(filename string) (*gos.File, error) {
	fd, err := syscall.Open(filename, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open Bifröst binary %q: %w", filename, err)
	}
	file := gos.NewFile(uintptr(fd), filename)
	fail := func(err error) (*gos.File, error) {
		_ = file.Close()
		return nil, err
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return fail(fmt.Errorf("cannot inspect Bifröst binary %q: %w", filename, err))
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Mode&0111 == 0 {
		return fail(fmt.Errorf("bifröst binary is not an executable regular file: %s", filename))
	}
	return file, nil
}

func validateDarwinServiceConfiguration(filename string) error {
	relative, err := filepath.Rel(darwinServiceStateDirectory, filename)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("configuration must be located below %s", darwinServiceStateDirectory)
	}
	for directory := filepath.Dir(filename); ; directory = filepath.Dir(directory) {
		if err := validateSecureDarwinServiceDirectory(directory, 0750); err != nil {
			return err
		}
		if directory == darwinServiceStateDirectory {
			break
		}
	}
	info, err := gos.Lstat(filename)
	if err != nil {
		return fmt.Errorf("cannot access configuration %q: %w", filename, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration is not a regular file: %s", filename)
	}
	if err := validateDarwinServiceOwnershipAndMode(filename, info, 0137); err != nil {
		return fmt.Errorf("insecure configuration: %w", err)
	}
	return nil
}

func ensureSecureDarwinServiceDirectory(path string, mode gos.FileMode) error {
	info, err := gos.Lstat(path)
	if gos.IsNotExist(err) {
		if err := validateNearestDarwinServiceAncestor(path); err != nil {
			return err
		}
		if err := gos.MkdirAll(path, mode); err != nil {
			return err
		}
		if err := gos.Chown(path, 0, 0); err != nil {
			return err
		}
		if err := gos.Chmod(path, mode); err != nil {
			return err
		}
		info, err = gos.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("expected directory: %s", path)
	}
	if err := validateDarwinServiceOwnershipAndMode(path, info, 0022); err != nil {
		return fmt.Errorf("insecure service directory: %w", err)
	}
	if info.Mode().Perm()&0700 != mode&0700 {
		return fmt.Errorf("service directory owner permissions are too restrictive: %s", path)
	}
	if permissions := info.Mode().Perm() & mode; permissions != info.Mode().Perm() {
		if err := gos.Chmod(path, permissions); err != nil {
			return err
		}
	}
	return validateDarwinServicePathAncestors(path)
}

func validateNearestDarwinServiceAncestor(path string) error {
	for current := filepath.Dir(filepath.Clean(path)); current != string(filepath.Separator); current = filepath.Dir(current) {
		if _, err := gos.Lstat(current); gos.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		return validateDarwinServicePathAncestors(current)
	}
	return nil
}

func validateSecureDarwinServiceDirectory(path string, maximumMode gos.FileMode) error {
	info, err := gos.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("expected directory: %s", path)
	}
	forbidden := gos.FileMode(0777) &^ maximumMode
	if err := validateDarwinServiceOwnershipAndMode(path, info, forbidden); err != nil {
		return fmt.Errorf("insecure service directory: %w", err)
	}
	return nil
}

func validateDarwinServicePathAncestors(path string) error {
	for current := filepath.Clean(path); current != string(filepath.Separator); current = filepath.Dir(current) {
		info, err := gos.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("expected directory: %s", current)
		}
		if err := validateDarwinServiceOwnershipAndModeWithGroup(current, info, 0022, false); err != nil {
			return fmt.Errorf("insecure service directory ancestor: %w", err)
		}
	}
	return nil
}

func validateDarwinServiceOwnershipAndMode(path string, info gos.FileInfo, forbidden gos.FileMode) error {
	return validateDarwinServiceOwnershipAndModeWithGroup(path, info, forbidden, true)
}

func validateDarwinServiceOwnershipAndModeWithGroup(path string, info gos.FileInfo, forbidden gos.FileMode, requireWheel bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect ownership of %s", path)
	}
	if !darwinServiceOwnershipAndModeSecure(stat.Uid, stat.Gid, info.Mode(), forbidden, requireWheel) {
		return fmt.Errorf("%s has insecure ownership or permissions (uid=%d, gid=%d, mode=%04o)", path, stat.Uid, stat.Gid, info.Mode().Perm())
	}
	if err := validateDarwinServiceNoAcl(path); err != nil {
		return err
	}
	return nil
}

func validateDarwinServiceNoAcl(path string) error {
	listing, err := runDarwinServiceCommand(darwinServiceLs, "-lde", path)
	if err != nil {
		return err
	}
	fields := strings.Fields(listing)
	if len(fields) == 0 || strings.Contains(fields[0], "+") {
		return fmt.Errorf("%s must not have an access-control list", path)
	}
	return nil
}

func installedDarwinServiceConfiguration() (string, error) {
	info, err := gos.Lstat(darwinServiceConfigurationRef)
	if err != nil {
		return "", fmt.Errorf("cannot access installed service configuration reference: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("installed service configuration reference is not a regular file")
	}
	if err := validateDarwinServiceOwnershipAndMode(darwinServiceConfigurationRef, info, 0177); err != nil {
		return "", err
	}
	raw, err := gos.ReadFile(darwinServiceConfigurationRef)
	if err != nil {
		return "", err
	}
	var filename string
	if err := json.Unmarshal(raw, &filename); err != nil {
		return "", fmt.Errorf("invalid installed service configuration reference: %w", err)
	}
	if filename == "" {
		return "", fmt.Errorf("installed service configuration reference is empty")
	}
	return filename, nil
}

type darwinServiceLock struct {
	file *gos.File
}

func acquireDarwinServiceLock() (*darwinServiceLock, error) {
	if err := ensureSecureDarwinServiceDirectory(filepath.Dir(darwinServiceLockPath), 0755); err != nil {
		return nil, err
	}
	if err := validateDarwinServicePathAncestors(filepath.Dir(darwinServiceLockPath)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(darwinServiceLockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := gos.NewFile(uintptr(fd), darwinServiceLockPath)
	fail := func(err error) (*darwinServiceLock, error) {
		_ = file.Close()
		return nil, err
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return fail(err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		!darwinServiceOwnershipAndModeSecure(stat.Uid, stat.Gid, gos.FileMode(stat.Mode), 0077, true) {
		return fail(fmt.Errorf("service lock has insecure type, ownership or permissions: %s", darwinServiceLockPath))
	}
	if err := validateDarwinServiceNoAcl(darwinServiceLockPath); err != nil {
		return fail(err)
	}
	if err := syscall.Fchmod(fd, 0600); err != nil {
		return fail(err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return fail(err)
	}
	return &darwinServiceLock{file: file}, nil
}

func (this *darwinServiceLock) release() {
	_ = syscall.Flock(int(this.file.Fd()), syscall.LOCK_UN)
	_ = this.file.Close()
}

func stageDarwinServiceBytes(source []byte, target string, mode gos.FileMode) (string, error) {
	return stageDarwinServiceReader(bytes.NewReader(source), target, mode)
}

func stageDarwinServiceReader(source io.Reader, target string, mode gos.FileMode) (_ string, rErr error) {
	file, err := gos.CreateTemp(filepath.Dir(target), filepath.Base(target)+".new.*")
	if err != nil {
		return "", err
	}
	filename := file.Name()
	defer func() {
		if rErr != nil {
			_ = gos.Remove(filename)
		}
	}()
	if _, err := io.Copy(file, source); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := gos.Chown(filename, 0, 0); err != nil {
		return "", err
	}
	if err := gos.Chmod(filename, mode); err != nil {
		return "", err
	}
	return filename, nil
}

func (this *darwinServiceRegistration) fail(cause error, wasLoaded bool) error {
	rollbackErr := this.rollback(wasLoaded)
	if rollbackErr != nil {
		return fmt.Errorf("%w; cannot restore previous service installation: %v", cause, rollbackErr)
	}
	return cause
}

func (this *darwinServiceRegistration) rollback(wasLoaded bool) error {
	if this.finished {
		return nil
	}
	this.finished = true
	var failures []string
	if _, err := runDarwinServiceCommand(darwinServiceLaunchctl, "bootout", darwinServiceSystemTarget); err != nil {
		loaded, checkErr := darwinServiceLoaded()
		if checkErr != nil || loaded {
			failures = append(failures, err.Error())
		}
	}
	if err := this.restoreFiles(); err != nil {
		failures = append(failures, err.Error())
	}
	if wasLoaded {
		if this.enabledBefore != nil {
			if err := setDarwinServiceEnabledContext(context.Background(), true); err != nil {
				failures = append(failures, err.Error())
			}
		}
		if _, err := runDarwinServiceCommand(darwinServiceLaunchctl, "bootstrap", "system", darwinServicePlist); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if this.enabledBefore != nil {
		if err := setDarwinServiceEnabledContext(context.Background(), *this.enabledBefore); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func darwinServiceLoaded() (bool, error) {
	return darwinServiceLoadedContext(context.Background())
}

func darwinServiceLoadedContext(ctx context.Context) (bool, error) {
	command := exec.CommandContext(ctx, darwinServiceLaunchctl, "print", darwinServiceSystemTarget)
	command.Env = darwinServiceCommandEnvironment()
	if err := command.Run(); err == nil {
		return true, nil
	} else if ctx.Err() != nil {
		return false, ctx.Err()
	} else if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 113 {
		return false, nil
	} else {
		return false, err
	}
}

func runDarwinServiceCommand(executable string, args ...string) (string, error) {
	return runDarwinServiceCommandContext(context.Background(), executable, args...)
}

func runDarwinServiceCommandContext(ctx context.Context, executable string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, executable, args...)
	command.Env = darwinServiceCommandEnvironment()
	output, err := command.CombinedOutput()
	plain := strings.TrimSpace(string(output))
	if err != nil {
		return plain, fmt.Errorf("%s %s failed: %w: %s", executable, strings.Join(args, " "), err, plain)
	}
	return plain, nil
}

func darwinServiceCommandEnvironment() []string {
	return []string{"HOME=/var/root", "PATH=" + darwinServiceExecutablePath}
}

func darwinServicePlistContents(configurationFilename string, options ...common.ServiceRunOptions) []byte {
	escape := func(value string) string {
		var result bytes.Buffer
		_ = xml.EscapeText(&result, []byte(value))
		return result.String()
	}
	watch := ""
	if len(options) > 0 && options[0].Watch.IsEnabled() {
		watch = "\n        <string>--watch=" + escape(options[0].Watch.String()) + "</string>"
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>run</string>
        <string>--configuration=%s</string>
        <string>--log.colorMode=never</string>%s
    </array>
    <key>UserName</key>
    <string>root</string>
    <key>GroupName</key>
    <string>wheel</string>
    <key>WorkingDirectory</key>
    <string>%s</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>%s</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>ExitTimeOut</key>
    <integer>60</integer>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
    <key>Umask</key>
    <integer>23</integer>
</dict>
</plist>
`,
		escape(darwinServiceLabel),
		escape(darwinServiceBinary),
		escape(configurationFilename),
		watch,
		escape(darwinServiceStateDirectory),
		escape(darwinServiceExecutablePath),
		escape(darwinServiceStandardOutputPath),
		escape(darwinServiceStandardErrorPath),
	))
}
