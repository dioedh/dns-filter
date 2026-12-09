log:
  level: __LEVEL__

plugins:
  - tag: cache
    type: cache
    args:
      size: __CACHE_SIZE__
      lazy_cache_ttl: 86400

  - tag: upstream
    type: forward
    args:
      concurrent: __CONC__
      upstreams:
__UPSTREAM_LIST__

  - tag: wl
    type: domain_set
    args:
      files:
        - "/data/adb/dns-filter/rules/whitelist.txt"

  - tag: bl
    type: domain_set
    args:
      files:
        - "/data/adb/dns-filter/rules/block.txt"

  - tag: main
    type: sequence
    args:
      - exec: $cache
      - matches: qname $wl
        exec: $upstream
      - matches: qtype 255
        exec: reject 3
      - matches: qname $bl
        exec: reject 3
      - exec: $upstream

  - tag: udp_server
    type: udp_server
    args:
      entry: main
      listen: "127.0.0.1:15533"

  - tag: udp_server6
    type: udp_server
    args:
      entry: main
      listen: "[::1]:15533"

  - tag: tcp_server
    type: tcp_server
    args:
      entry: main
      listen: "127.0.0.1:15533"