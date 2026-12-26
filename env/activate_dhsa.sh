#!/usr/bin/env bash
# Source this file before running DHSA scripts:
#   source /home/lhl/dhsa/env/activate_dhsa.sh
export DHSA_ENV_DIR="/home/lhl/dhsa/env"
export DHSA_PYTHON="/home/lhl/anaconda3/envs/dhsa/bin/python"
export PATH="/home/lhl/anaconda3/envs/dhsa/bin:/home/lhl/dhsa/env/php82:/home/lhl/dhsa/env/php56/bin:$PATH"
export LD_LIBRARY_PATH="/home/lhl/dhsa/env/chrome_libs/usr/lib/x86_64-linux-gnu:/home/lhl/dhsa/env/php56/lib:${LD_LIBRARY_PATH:-}"
export JAVA_HOME="/usr/lib/jvm/java-11-openjdk-amd64"
