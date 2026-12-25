# FastNetMon Community for the interop lane, plus what the bundled
# notify script needs. The official image ships bash, awk, sed, grep and
# flock(1) (util-linux) but not curl or jq. The script needs both: jq validates
# duplicate responses before they can confirm a previously admitted intent.
# python3 is for the starter kit (docker-compose.fastnetmon.yml), whose demo
# sends its synthetic flood from inside the container.
# The attack-details folder is missing from the image, so FastNetMon cannot
# write the per-ban details file it keeps beside the notify call.
FROM ghcr.io/pavel-odintsov/fastnetmon-community:1.2.10@sha256:f4fe32ed7086b8eea55489e6e97cc1a3ec7dbd42f23fa2fd963e033f6c98b481

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl jq python3 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/fastnetmon_attacks
