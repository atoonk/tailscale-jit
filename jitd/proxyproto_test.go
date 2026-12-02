package main

import (
	"net"
	"testing"
)

func TestProxyListenerReportsClientAddr(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := proxyListener(base)
	defer ln.Close()

	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- "accept: " + err.Error()
			return
		}
		defer c.Close()
		buf := make([]byte, 1)
		c.Read(buf) // the header is read with the first byte
		got <- c.RemoteAddr().String()
	}()

	c, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("PROXY TCP4 100.64.0.5 100.77.246.73 51234 80\r\nx"))
	if a := <-got; a != "100.64.0.5:51234" {
		t.Errorf("RemoteAddr = %q, want 100.64.0.5:51234", a)
	}
}

func TestProxyListenerRejectsMissingHeader(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := proxyListener(base)
	defer ln.Close()

	res := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			res <- err
			return
		}
		defer c.Close()
		_, err = c.Read(make([]byte, 1))
		res <- err
	}()

	c, err := net.Dial("tcp", base.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if err := <-res; err == nil {
		t.Error("a connection without a PROXY header was accepted")
	}
}
