// Package browsertest drives a headless Chromium for the tests of the kiosk
// and admin page scripts, which no other test runs. Its code requires the
// build tag browser, which only the tests set, and a Chromium binary, which
// the lab's builder has.
package browsertest
