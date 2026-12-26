#!/bin/bash
# Builds the app from wt/klavidor-app and signs it with the test key, into apk/klavidor.apk.
set -e; W=$HOME/.cache/klavidor-sim; M=$HOME/src/Kemlock/wt/klavidor-app/mobile
docker run --rm --cpus 3 --cpu-shares 128 --memory 7g -v $HOME/Android/Sdk:/sdk -v $W/jdk:/jdk:ro -v $W/gradle:/root/.gradle -e JAVA_HOME=/jdk -e ANDROID_HOME=/sdk -e ANDROID_SDK_ROOT=/sdk -v kemlock-pubcache:/pub-cache -e PUB_CACHE=/pub-cache -v $HOME/src/Kemlock:$HOME/src/Kemlock -w $M kemlock-flutter:3.50.3-clang bash -c "git config --global --add safe.directory '*'; flutter build apk --release --target-platform android-x64" | tail -4
export JAVA_HOME=$W/jdk; S=$(ls -d $HOME/Android/Sdk/build-tools/36* | tail -1)/apksigner
A=$(ls -t $M/build/app/outputs/flutter-apk/*.apk | head -1); $S sign --ks $W/tmp/test.jks --ks-pass pass:android --out $W/apk/klavidor.apk $A; ls -la $W/apk/klavidor.apk
