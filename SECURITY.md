# Security policy

`neutron` implements its own OpenPGP subset, bcrypt, and Proton SRP on the Go
standard library, so security and cryptography bugs matter a lot here.

## Reporting a vulnerability

Please don't open a public GitHub issue for a security or cryptography bug.
Use GitHub's [private vulnerability reporting](https://github.com/jonreyna/neutron/security/advisories/new)
for this repository instead.

Include enough detail to reproduce the issue (such as a minimal input, packet
dump, or failing test case). Never include real Proton account credentials or
private keys.
