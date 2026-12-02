// Package cryptomodeltest is the shared verification harness that every
// [cryptomodel.Interface] implementation must pass.
//
// [Run] runs property, packet-structure, boundary, failure-mode, and golden
// vector tests in parallel against any implementation. [VerifyGoldenVector]
// validates a single captured Proton Drive vector produced by
// "neutron debug capture".
package cryptomodeltest
