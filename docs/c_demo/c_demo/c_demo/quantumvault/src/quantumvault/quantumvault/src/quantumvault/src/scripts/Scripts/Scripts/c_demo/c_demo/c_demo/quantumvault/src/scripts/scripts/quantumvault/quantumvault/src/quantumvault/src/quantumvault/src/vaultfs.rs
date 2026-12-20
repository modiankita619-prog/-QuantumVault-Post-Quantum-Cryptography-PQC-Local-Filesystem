#!/usr/bin/env bash
# Week 4 C demo: password-protected key (scrypt + AES-256-GCM), mlock and explicit_bzero.
set -e
cd "$(dirname "$0")/../c_demo"
gcc -Wall -Wextra -O2 -I. secure_demo.c qv_secure.c -o secure_demo -lcrypto
./secure_demo
