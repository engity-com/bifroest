# Contributing Guidelines

Bug fixes, features and documentation improvements are welcome via [GitHub pull requests](https://docs.github.com/articles/about-pull-requests) (PRs). [Engity](https://engity.com) reviews proposals for relevance and scope before accepting them.

## How to Contribute

1. [Fork this repository](https://github.com/engity-com/bifroest/fork) and develop your changes from `main`.
2. Add or update tests and documentation affected by your change.
3. [Submit a pull request](https://docs.github.com/articles/creating-a-pull-request) describing the motivation, related issues and how you verified the changes.
4. Read and agree to our [Contributor License Agreement](CLA.md) as requested in the pull request.

### Technical Requirements

- Your PR must pass the required CI checks.
- Go changes must follow [Go best practices](https://go.dev/doc/effective_go).
- Sign off your commits with `Signed-off-by: <Your-Name> <Your-email>`. [Learn more about signing off on commits](https://docs.github.com/en/organizations/managing-organization-settings/managing-the-commit-signoff-policy-for-your-organization).

Signing off a commit is different from cryptographically signing it, for example with GPG.

### Go test selection and CI caches

`mise run test:go:native` runs the full core suite by default, on every supported
host OS. The optional `skip_generic_tests` build tag excludes only selected
portable policy/format matrices, Helm rendering matrices and the long-running
Pebble renewal integration test. Native filesystem, locking, process and
transport checks remain enabled.

To reproduce the narrower CI selection, set `GO_TEST_TAGS` to
`skip_generic_tests` before running the task, or pass
`-tags=skip_generic_tests` directly to `go test`. `GO_TEST_TAGS` is a comma-separated
list and is also added to the separate `local_build,local_kind` test invocation.
Linux CI keeps the full suite; the macOS and Windows matrix entries set the tag.
`GO_TEST_PARALLELISM` controls package compilation/testing concurrency and defaults
to `2`, including on Windows; use `1` when diagnosing resource contention.

The `Warm native Go test caches` workflow compiles the macOS/Windows test packages
on trusted pushes to `main`, without running their tests or packaging releases.
It uses the same verified vendored source bundle and cache identity as the host
test jobs. This provides a baseline for new PRs: GitHub's PR merge-ref caches
cannot be restored by unrelated PRs. The baseline becomes available after the
first successful warm-up on `main`; existing PR caches remain usable.

### PR Approval

Engity's Bifröst team reviews the PR and may request changes. Once it is approved and the required checks pass, a reviewer merges it into [`main`](https://github.com/engity-com/bifroest/tree/main).

### Release process

Releases have no fixed schedule. Merging a PR into `main` does not publish a release; the maintainers decide when contributions are included in one.

If your change requires users to adapt their configuration or installation when upgrading, include the necessary instructions in the [upgrade notes](docs/setup/upgrade.md) with your PR.

You do not need to create release tags, write release announcements or publish artifacts. Follow [GitHub releases](https://github.com/engity-com/bifroest/releases) to see when your contribution becomes available.
