// Package browsertest drives a headless Chromium for the tests of the
// scripts of the kiosk page and the admin pages. No other test runs those
// scripts. The package is not part of any build of the service: its code
// requires the build tag browser, which only the tests set, and it needs a
// Chromium binary, which the lab's builder has.
package browsertest
