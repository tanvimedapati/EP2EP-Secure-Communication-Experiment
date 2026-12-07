#!/bin/sh
case "$PLUTO_VERB" in
up-host|up-client)
    exec nft add element inet onedome_od peers "{ $PLUTO_PEER }"
    ;;
esac
exit 0
