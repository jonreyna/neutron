// Package term reads passwords and prompt answers on Linux, using ioctl
// system calls from the standard library.
//
// [ReadPassword] and [ReadPasswordContext] turn off echo on a terminal,
// read one line, and always restore the terminal settings, including when
// the context is canceled. [ReadLineContext] reads one line from any file
// descriptor without touching terminal settings. Every read takes one byte
// at a time, so a username, a password, and a two-factor code can all come
// from one piped input. [IsTerminal] tells the two cases apart.
package term
