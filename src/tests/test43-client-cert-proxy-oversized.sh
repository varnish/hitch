#!/bin/sh
# A client certificate too large for the PROXY header must be omitted,
# not crash the worker.

. hitch_test.sh

# The TLS 1.3 session tickets embed the client certificate, and an
# OpenSSL 1.x s_client rejects tickets this large.
if openssl version | grep -q '^OpenSSL 1\.'
then
	skip "OpenSSL 1.x client cannot handle the session tickets"
fi

BACKENDPORT=$(expr $LISTENPORT + 1600)

# A client certificate whose PEM encoding exceeds the ring buffer slot.
run_cmd openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key \
	-out ca.pem -subj /CN=bigca -days 1
run_cmd openssl req -newkey rsa:2048 -nodes -keyout client.key \
	-out client.csr -subj /CN=bigclient
printf '1.2.3.4=ASN1:UTF8String:%s\n' \
	"$(head -c 40000 /dev/zero | tr '\0' A)" >ext.cnf
run_cmd openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key \
	-CAcreateserial -out client.crt -days 1 -extfile ext.cnf
cat client.crt client.key >client.pem

parse_proxy_v2 $BACKENDPORT >proxy.dump &

cat >hitch.cfg <<EOF
backend = "[127.0.0.1]:$BACKENDPORT"
frontend = "[*]:$LISTENPORT"
pem-file = "${CERTSDIR}/default.example.com"
client-verify = optional
client-verify-ca = "$TEST_TMPDIR/ca.pem"
write-proxy = on
proxy-client-cert = on
EOF

start_hitch --config=hitch.cfg

s_client -delay=1 -cert client.pem

cat proxy.dump
run_cmd -s 1 grep ERROR proxy.dump
run_cmd grep "PP2_TYPE_SSL client" proxy.dump | grep -q "0x7"
run_cmd grep "PP2_TYPE_SSL verify" proxy.dump | grep -q "0x0"
run_cmd -s 1 grep "TLV 0xe0" proxy.dump
run_cmd grep -q "certificate too large" hitch.log
run_cmd -s 1 grep "exited" hitch.log
