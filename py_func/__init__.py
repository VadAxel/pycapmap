"""pycapmap - create a nice map from a pcap.

    engine        picks the Rust core (core/) or engine_py, caches the scan
    engine_py     reference engine: flows, fingerprints, packet index
    fingerprint   JA3 / JA4 family
    store         loads what an engine wrote
    session       lenses, filter language, queries
    decode        packets on demand: field tree, hex, stream
    enrich        country lookup, blocklist
    server        the local app
    web/          the page
"""
