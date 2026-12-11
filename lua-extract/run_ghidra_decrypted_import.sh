#!/bin/bash
export JAVA_HOME="C:/Program Files/Java/jdk-21"
export PATH="/c/Program Files/Java/jdk-21/bin:$PATH"
"/d/Tools/Ghidra-11.3.2/ghidra_11.3.2_PUBLIC/support/analyzeHeadless.bat" \
  "F:\JB_Testing\basilica\lua-extract\ghidra-project-decrypted" decrypted_proj \
  -import "F:\JB_Testing\SilverPalaceClient-Win64-Shipping.decrypted.iat.exe" \
  -log "F:\JB_Testing\basilica\lua-extract\ghidra_decrypted_import.log"
