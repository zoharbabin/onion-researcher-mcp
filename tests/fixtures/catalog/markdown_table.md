# Synthetic catalog (test fixture, not real data)

Every name and address in this file is generated. The `FIXTURE-SECRET` values are fake
credential-like data. A parser must never read or keep them.

## Table one: name and link in the first column

| Name | Status | Login | Notes |
| --- | --- | --- | --- |
| [Example Group One](http://3x6chcyuwq3lqs6cbc46ilulmsr5vb4c2olqp4dzozrjvk6peb2zt6ad.onion/) | ONLINE | someone@example.invalid:FIXTURE-SECRET-0001 | seen twice |
| [Example Group Two](http://fdog3efp75sbekgmjecnk4y2c2l46yjet7oofe7gzylgw2mdzphqhxqd.onion/blog/index.html) | OFFLINE | user: fixture-user-2 pass: FIXTURE-SECRET-0002 | path is dropped |
| http://mydl5j6c6alnkpqeel2dbjzy2dmauxqrqkivdhp4hkerdd63utfgx7id.onion/ | VALID | FIXTURE-SECRET-0003 |
| [Example Group Four](https://hewa53gv5juzvu5t7hjjtpst6au5cmmli36reu4ogwx3fu7hq7cbreqd.onion:8080/) | EXPIRED
| Example Group Five (no link) | ONLINE | FIXTURE-SECRET-0005 | |
| [Clearnet Mirror](https://www.example.com/) | ONLINE | | |
| [Old V2 Site](http://abcdefghijklmnop.onion/) | OFFLINE | | |
| [Bad Checksum Site](http://gzf5wt6txmp5p4pxlsqaodk65fxoev7uklmwpm6xqyxks5s2nksbm7id.onion/) | ONLINE | | |
| [Tricky Userinfo](http://o47rree2thvwoy73x7i4mbve2xp2uzdci5iq6vgqqllqiaimikamxjid.onion@evil.example/) | ONLINE | | |
| [Tricky Userinfo Two](http://FIXTURE-SECRET-0006@o47rree2thvwoy73x7i4mbve2xp2uzdci5iq6vgqqllqiaimikamxjid.onion/) | ONLINE | | |
| [Example Group One](http://3x6chcyuwq3lqs6cbc46ilulmsr5vb4c2olqp4dzozrjvk6peb2zt6ad.onion/) | OFFLINE | | |

Text between the tables is ignored. So is this link: [not in a table](http://tiotlv36annokidfxpfqjzofgeyxhjlriz3jadaprxbti25m6cmugdid.onion/).

## Table two: separate link column, bare URLs

| Group | Link | Status | Mirror | Password |
|---|---|---|---|---|
| Example Group Six | http://je6a7nxxoeymbigjq7plfb62y7lenpsc6vaxdqnh4qx7phxwpps5vuid.onion/ | ONLINE | http://m2xtbdc3fweerv7mzp4i5txhuetv5sbtlkiv2k2qttw3nu3fhe3wsyad.onion/ | FIXTURE-SECRET-0007 |
| Example Group Seven | [open](http://njdo4vhsrd56fcteeemngpaoxvhg4oezr2v4op2q6r6rglvs4vwnnhqd.onion/) | OFFLINE | | FIXTURE-SECRET-0008 |
| Example Group Eight | | ONLINE | http://brticanrlamqlxtmvbzbco3xxj43mrs4g4v7conjyyrwj7zpkg6mtdad.onion/ | FIXTURE-SECRET-0009 |
| Bell char name  here | http://qmn2vkr3tneprrwhdlc6uf5hzg2prdtsbdimvlspmo7jr2fg6ynff2yd.onion/ | ONLINE |
| <b>Example</b> Group Nine | mqf4dlz24d5laiynfcscgut75spfqtytybtosf2da2dlsasaxre7htyd.onion | online |

## Table three: ragged

| **Name** | **Status** |
|---|---|
| [Ragged One](http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/)
| [Ragged Two](http://4cj7idqrhjowdzlgqyutwng74zdhww3ev46parjfneaxq2ybrx3zhaid.onion/) | ONLINE | extra | cells | FIXTURE-SECRET-0010 | and | more | cells
|
