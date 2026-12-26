// Package browsertest drives a headless Chromium, and for some tests also a
// headless Firefox, for the tests of the kiosk and admin page scripts, which
// no other test runs. Its code requires the build tag browser, which only the
// tests set, and the browsers' binaries, which the lab's builder has.
package browsertest
