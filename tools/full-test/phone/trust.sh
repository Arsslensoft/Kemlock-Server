# On the phone, as root, after each start of the emulator: trusts the run's own certificate authority (<hash>.0, beside this file).
set -e
mkdir -p /data/local/tmp/ca; cp /apex/com.android.conscrypt/cacerts/* /data/local/tmp/ca/; cp /data/local/tmp/*.0 /data/local/tmp/ca/
mount -t tmpfs tmpfs /system/etc/security/cacerts; cp /data/local/tmp/ca/* /system/etc/security/cacerts/; chown root:root /system/etc/security/cacerts/*; chmod 644 /system/etc/security/cacerts/*; chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts/*
for p in 1 $(pidof zygote64) $(pidof zygote); do nsenter --mount=/proc/$p/ns/mnt -- mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; done; ls /apex/com.android.conscrypt/cacerts | wc -l
