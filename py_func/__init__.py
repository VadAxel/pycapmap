"""trawl - read a packet capture as streams: filter, search, extract, compare.

    engine        picks the Rust core (core/) or engine_py, caches the scan
    engine_py     reference engine: flows, tunnels, fingerprints, packet index
    detect        names the protocol from the payload
    fingerprint   JA3 / JA4 family, HASSH
    quic          QUIC Initial packets: the hellos inside them
    store         loads what an engine wrote
    session       lenses, filter language, queries
    decode        packets on demand: field tree, hex, stream
    extract       what a session carried: files, certificates, keys, logins, mail
    x509          certificate fields
    tlsdec        TLS decryption with a key log, HTTP/2 inside it
    pattern       search terms -> bytes and masks
    rxprog        a regular expression as a program the Rust core runs
    content       reference search and digest passes over the packets
    search        runs those in the background, keeps the results beside the scan
    compare       what two captures have in common
    simsig        similarity signature of how a stream begins
    export        what a filter matches as pcap, CSV or JSON
    enrich        country lookup, blocklist
    server        the local app
    mcp           the same queries as tools for an LLM client
    web/          the page
"""
