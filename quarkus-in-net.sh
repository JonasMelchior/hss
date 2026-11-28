#!/usr/bin/env bash
# usage: ./quarkus-in-net.sh <docker-network> <name> [extra mvn args]
set -euo pipefail
NET=$1; NAME=$2; shift 2

# 1. Placeholder container that owns the network namespace
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --rm --name "$NAME" --network "$NET" --network-alias "$NAME" \
  --ip 10.97.0.130 alpine sleep infinity >/dev/null

# 2. Expose its namespace to `ip netns`
PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
sudo mkdir -p /run/netns /etc/netns/"$NAME"
sudo ln -sfT /proc/"$PID"/ns/net /run/netns/"$NAME"

# 3. Use Docker's embedded DNS inside the namespace
#    (ip netns exec bind-mounts this over /etc/resolv.conf)
echo "nameserver 127.0.0.11" | sudo tee /etc/netns/"$NAME"/resolv.conf >/dev/null

# 4. Run Quarkus dev mode in that namespace, as your own user
sudo ip netns exec "$NAME" \
  sudo -u "$USER" env "PATH=$PATH" "HOME=$HOME" ${JAVA_HOME:+"JAVA_HOME=$JAVA_HOME"} \
  mvn quarkus:dev -Doc.use-tls=false \
  -Didms.url=http://10.97.0.110:8080/idms/token \
  -Dkms.url=http://10.97.0.120:8090/keymanagement/identity/v1 \
  -Dsip.ip=10.97.0.130 \
  "-Dsip.scscf.route=sip:10.97.0.32:5060;lr;transport=tcp" \
  -Dmcdata.psi=sip:mcdata@mcx-as.ims.mnc001.mcc001.3gppnetwork.org \
  -Dquarkus.datasource.jdbc.url=jdbc:postgresql://10.97.0.80:5432/mcx \
  -Dtelemetry.influxdb.url=http://10.97.0.90:8086 \
  -Dpcc.mode=DISABLED \
  -Dquarkus.http.host=0.0.0.0 "$@"
