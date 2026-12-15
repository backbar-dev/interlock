// Package demo holds the demonstration build's own code: the two shared
// accounts of a public demonstration, the throwaway delivery each sign-in's
// code is sent to, and the mailbox that holds those messages for the code
// page. Every other file of the package carries the build tag demo, so the
// standard build compiles none of it, and nothing in the standard build
// imports it. This file declares nothing.
//
// The gateway is built with it by
//
//	go build -tags demo
//
// and the image built so carries the label org.backbar.gateway.build=demo.
// The standard image carries org.backbar.gateway.build=standard, refuses
// every DEMO_ setting, and refuses a database a demonstration build made.
package demo
