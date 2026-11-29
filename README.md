# pycapmap

![Settings Window](https://github.com/VadAxel/pycapmap/blob/main/images/logo.png)

## Create a nice map from a pcap

### Latest Release

* https://github.com/VadAxel/pycapmap/releases/tag/pycapmap.v.1.04

### Instructions

* `python pycapmap.py capture.pcap`
* Or `python pycapmap.py` and choose your pcap.
* 20x faster: `python pycapmap.py --build` (needs cargo).
* Docker: `docker build -t pycapmap .` then `docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD:/data:ro" pycapmap`

### Functions

* The bigger node has more data. Click a node to filter on it.

* Works with big pcaps.

* Geo location

* Bad IP check

* JA3, JA3S, JA4, JA4S, JA4H, JA4X, JA4T, JA4TS, JA4SSH

* Lenses: rare, beacon, rare fp, thin, scan

* Noise button hides broadcast and discovery.

* Right click a value to filter on it. Cmd/ctrl click to pick several, shift click for a range.

* Filter terms can be dragged, switched off and removed. Click a header to sort.

* Packets, decode, hex, stream

### Filter

```
ip:10.0.0.0/8 port:443,80 port>1023 name:google ja4:t13d cc:RU,SE bytes>1MB dur>10m tls<1.3 t>120 is:beacon -is:noise ( a or b )
```

* Keys: ip client server port cport proto svc app name cc tls t flow fp ja3 ja3s ja4 ja4s ja4h ja4x ja4t ja4ts ja4ssh
* Numbers: bytes up down pkts dur period
* is: noise rare beacon rarefp thin scan syn bad badfp internal external tls http ssh dns

### CC

* IP Geolocation by DB-IP https://db-ip.com

* Easily replaceble. 

* JA4+ by FoxIO https://github.com/FoxIO-LLC/ja4 (JA4: BSD 3-Clause, the rest: FoxIO License 1.1)

### Bad IPs

* Original source: https://github.com/stamparm/ipsum/tree/master  

* More IPs have been added from different sources.

* Easily replaceble to your own list. 

* Bad fingerprints: your own list in `database/badfp.txt`.

### Illustration

![Settings Window](https://github.com/VadAxel/pycapmap/blob/main/images/pycapmapimg4.jpg)
