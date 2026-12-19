#!/usr/bin/env bash
# Week 3 C demo: ML-DSA-65 (CRYSTALS-Dilithium) sign and verify.
set -e
cd "$(dirname "$0")/../c_demo"
gcc -Wall -Wextra -O2 -I. dsa_demo.c qv_sign.c -o dsa_demo -loqs
./dsa_demo
