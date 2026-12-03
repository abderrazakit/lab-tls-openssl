# Lab TLS avec OpenSSL : de la CA au déchiffrement dans Wireshark

## Objectif

Je voulais comprendre concrètement ce qui se passe quand un navigateur affiche le cadenas HTTPS : qui signe les certificats, comment le client décide de faire confiance au serveur, et ce qu'on voit réellement passer sur le réseau.

Dans ce lab, je fais tout moi-même, en local :

1. je crée ma propre **autorité de certification (CA)** ;
2. je crée un **certificat serveur** pour `localhost`, signé par cette CA ;
3. je lance un **serveur TLS** et je m'y connecte avec un client ;
4. j'observe le **handshake TLS 1.2 et TLS 1.3** dans Wireshark ;
5. je **déchiffre** une session TLS 1.3 grâce aux clés de session.

**Environnement :** Windows, Git Bash (OpenSSL 3.2), VS Code, Wireshark avec Npcap (capture sur le loopback).

---

## Les notions à connaître

### Chiffrement symétrique et asymétrique

- **Symétrique** (AES, ChaCha20) : la même clé sert à chiffrer et à déchiffrer. C'est très rapide, et c'est ce qui chiffre les données dans TLS. Le problème, c'est de partager cette clé sans qu'on l'intercepte.
- **Asymétrique** (RSA, ECDSA) : une **clé publique**, que tout le monde peut connaître, et une **clé privée**, que seul le propriétaire garde. On s'en sert pour **signer** et pour **prouver son identité**.

TLS combine les deux : l'asymétrique sert à s'authentifier et à se mettre d'accord sur une clé, puis le symétrique chiffre les échanges.

### Hachage et signature

- Un **hash** (SHA-256, SHA-384) est une empreinte de taille fixe : si une donnée change d'un seul bit, l'empreinte change complètement.
- Une **signature** est l'empreinte d'un document chiffrée avec une clé privée. N'importe qui peut la vérifier avec la clé publique correspondante. Elle prouve deux choses : *qui* a signé, et que le contenu *n'a pas été modifié*.

### Certificat X.509

Un certificat associe une **identité** à une **clé publique**, et cette association est garantie par la signature d'une CA. Les champs importants :

| Champ | Rôle |
|---|---|
| `subject` | à qui appartient le certificat (ex. `CN=localhost`) |
| `issuer` | qui l'a signé (ex. `CN=Lab Root CA`) |
| `validity` | dates de début et de fin de validité |
| `serialNumber` | numéro unique attribué par la CA |
| `subjectPublicKeyInfo` | la clé publique |
| `subjectAltName` (SAN) | les noms DNS / IP valides. C'est **ce que vérifient les navigateurs**, pas le CN |
| `basicConstraints` | `CA:TRUE` si le certificat peut signer d'autres certificats |

### PKI, CA et chaîne de confiance

Une **PKI** (Public Key Infrastructure) est l'ensemble des CA, des certificats et des règles qui permettent de faire confiance à une clé publique.

```
Lab Root CA  (auto-signée, connue du client)
     │  signe
     ▼
localhost    (certificat présenté par le serveur)
```

Le client possède déjà le certificat de la CA racine dans son **magasin de confiance**. Il vérifie que le certificat du serveur a bien été signé par cette CA et que le nom demandé correspond au SAN. Si tout est bon, il fait confiance au serveur. Sur Internet, c'est la même logique avec Let's Encrypt, DigiCert, etc.

### CSR

Une **CSR** (Certificate Signing Request) est la demande que le serveur envoie à la CA. Elle contient sa clé publique et son identité, et elle est signée avec sa clé privée pour prouver qu'il la possède. **La clé privée ne quitte jamais le serveur.**

### Le handshake TLS

Avant d'échanger des données, le client et le serveur négocient :
- la **version** de TLS et la **suite cryptographique** (ex. `TLS_AES_256_GCM_SHA384`) ;
- une **clé de session** commune, via un échange **ECDHE** (Diffie-Hellman sur courbe elliptique, ici `x25519`) ;
- l'**authentification** du serveur, grâce à son certificat et à une signature faite avec sa clé privée.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Serveur
    C->>S: ClientHello (versions, suites, SNI, key_share)
    S->>C: ServerHello (suite choisie, key_share)
    Note over C,S: À partir d'ici, tout est chiffré en TLS 1.3
    S->>C: EncryptedExtensions, Certificate, CertificateVerify, Finished
    C->>S: Finished
    C->>S: Données applicatives (HTTP...)
```

| | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Allers-retours pour le handshake | 2 | 1 |
| Certificat du serveur sur le réseau | en clair | chiffré |
| Échange de clés sans forward secrecy (RSA) | possible | supprimé |

### SNI et forward secrecy

- Le **SNI** (Server Name Indication) est le nom du site demandé. Il est envoyé dans le ClientHello et reste **visible en clair**, même en TLS 1.3.
- La **forward secrecy** vient de l'ECDHE : chaque session utilise des clés éphémères. Même si quelqu'un vole plus tard la clé privée du serveur, il ne peut pas déchiffrer les sessions enregistrées.

---

## Structure du projet

```
lab-tls-openssl/
├── .gitignore
├── README.md
├── captures/          captures d'écran du lab
├── ca/
│   ├── rootCA.key     clé privée de la CA (non publiée)
│   └── rootCA.crt     certificat de la CA
└── server/
    ├── server.ext     extensions du certificat serveur
    ├── server.key     clé privée du serveur (non publiée)
    ├── server.csr     demande de certificat
    └── server.crt     certificat du serveur signé par la CA
```

---

## Étape 0 : Préparer l'environnement

Toutes les commandes sont lancées dans **Git Bash**, depuis le dossier du projet :

```bash
mkdir -p ~/lab-tls-openssl/ca ~/lab-tls-openssl/server
cd ~/lab-tls-openssl
unset OPENSSL_CONF
export MSYS_NO_PATHCONV=1
openssl version -d
```

- `unset OPENSSL_CONF` : sur mon PC, PostgreSQL avait défini cette variable vers un fichier `openssl.cnf` qui n'existait pas, et OpenSSL plantait.
- `export MSYS_NO_PATHCONV=1` : sans ça, Git Bash transforme `-subj "/C=FR/..."` en chemin Windows.
- `openssl version -d` doit afficher `OPENSSLDIR: "/mingw64/etc/ssl"`.

Ces deux réglages ne valent que pour le terminal en cours : il faut les refaire dans chaque nouveau terminal.

---

## Étape 1 : Créer la CA racine

```bash
openssl req -x509 -new -newkey rsa:4096 -nodes -keyout ca/rootCA.key -out ca/rootCA.crt -sha256 -days 3650 -subj "/C=FR/O=Lab TLS/CN=Lab Root CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
```

| Option | Rôle |
|---|---|
| `req -x509 -new` | crée directement un certificat auto-signé |
| `-newkey rsa:4096` | génère une paire de clés RSA de 4096 bits |
| `-nodes` | clé privée non protégée par mot de passe (pratique en lab, à éviter en production) |
| `-keyout` / `-out` | fichiers de la clé privée et du certificat |
| `-sha256` | algorithme de hachage de la signature |
| `-days 3650` | validité de 10 ans |
| `-subj` | identité : pays (C), organisation (O), nom (CN) |
| `basicConstraints=CA:TRUE` | ce certificat est une CA |
| `keyUsage=keyCertSign,cRLSign` | il peut signer des certificats et des listes de révocation |

Vérification :

```bash
openssl x509 -in ca/rootCA.crt -noout -subject -issuer -ext basicConstraints,keyUsage
```

![Création et vérification de la CA racine](captures/01-ca-racine.jpeg)

**Ce qu'on observe :**
- `subject` et `issuer` sont identiques : le certificat est **auto-signé**, ce qui est normal pour une CA racine ;
- `CA:TRUE` : il a le droit de signer d'autres certificats ;
- `Certificate Sign, CRL Sign` : ses usages autorisés.

> **À retenir :** *A root CA is a self-signed certificate (subject = issuer) with CA:TRUE, used to sign other certificates.*

---

## Étape 2 : Créer le certificat du serveur

### 2.a : Le fichier d'extensions

Ce fichier indique à la CA quelles propriétés mettre dans le certificat du serveur.

**`server/server.ext`**
```
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
```

| Ligne | Signification |
|---|---|
| `CA:FALSE` | ce certificat ne peut pas signer d'autres certificats |
| `digitalSignature, keyEncipherment` | la clé sert à signer pendant le handshake |
| `serverAuth` | le certificat sert à authentifier un serveur TLS |
| `subjectAltName` | les noms valides du serveur |

### 2.b : Clé privée du serveur et CSR

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout server/server.key -out server/server.csr -subj "/C=FR/O=Lab TLS/CN=localhost"
openssl req -in server/server.csr -noout -subject -verify
```

![Génération de la clé serveur et de la CSR](captures/02-cle-serveur-csr.jpeg)

`self-signature verify OK` prouve que la CSR a été signée avec la clé privée du serveur, autrement dit que le demandeur possède bien cette clé.

> **À retenir :** *A CSR contains the server's public key and identity; it is signed with the server's private key to prove ownership, then sent to the CA.*

### 2.c : La CA signe la CSR

```bash
openssl x509 -req -in server/server.csr -CA ca/rootCA.crt -CAkey ca/rootCA.key -CAcreateserial -out server/server.crt -days 825 -sha256 -extfile server/server.ext
```

| Option | Rôle |
|---|---|
| `-req -in server.csr` | l'entrée est une CSR |
| `-CA` / `-CAkey` | certificat et clé privée de la CA qui signe |
| `-CAcreateserial` | crée `rootCA.srl` pour donner un numéro de série unique |
| `-days 825` | validité d'environ 2 ans |
| `-extfile` | ajoute les extensions de `server.ext` |

### 2.d : Vérifier la chaîne de confiance

```bash
openssl verify -CAfile ca/rootCA.crt server/server.crt
openssl x509 -in server/server.crt -noout -subject -issuer -ext subjectAltName
```

![Signature par la CA et vérification](captures/03-signature-verification.jpeg)

**Ce qu'on observe :**
- `server/server.crt: OK` : la chaîne de confiance est valide ;
- `issuer = Lab Root CA` et `subject = localhost` : cette fois, l'émetteur est différent du sujet ;
- le SAN contient bien `localhost` et `127.0.0.1`.

> **À retenir :** *The CA signs the CSR with its private key to issue the server certificate; a client verifies it with the CA's public key (chain of trust).*

---

## Étape 3 : Serveur TLS et tests côté client

Il faut deux terminaux Git Bash : un pour le serveur, un pour le client.

### 3.a : Terminal 1, le serveur

```bash
openssl s_server -accept 4433 -cert server/server.crt -key server/server.key -www
```

- `s_server` : OpenSSL joue le rôle d'un serveur TLS ;
- `-accept 4433` : écoute sur le port 4433 ;
- `-cert` / `-key` : certificat et clé privée du serveur ;
- `-www` : répond aux requêtes HTTP par une page d'état (utile pour le debug, jamais en production).

### 3.b : Terminal 2, le client

```bash
cd ~/lab-tls-openssl
unset OPENSSL_CONF

# Test 1 : le client fait confiance à la CA
echo | openssl s_client -connect localhost:4433 -CAfile ca/rootCA.crt -verify_hostname localhost -brief

# Test 2 : le client ne connaît pas la CA
echo | openssl s_client -connect localhost:4433 -verify_hostname localhost -verify_return_error -brief
```

![Serveur à gauche, tests client à droite](captures/04-tests-s-client.jpeg)

**Ce qu'on observe :**
- **Test 1** : `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, `Server Temp Key: X25519`, `Verification: OK`, `Verified peername: localhost`. Le client fait confiance au serveur grâce à la CA, et le nom correspond au SAN.
- **Test 2** : `unable to get local issuer certificate`. Sans la CA, le client refuse la connexion. Un navigateur réagit de la même façon face à un certificat qu'il ne connaît pas.
- Côté serveur : `alert unknown ca ... alert number 48`. C'est le client qui a prévenu le serveur qu'il ne reconnaissait pas sa CA avant de couper.
- `Connecting to ::1` : `localhost` est passé par IPv6. Pour Wireshark, j'utilise `127.0.0.1`.

> **À retenir :** *A TLS client trusts a server only if it can build a chain to a trusted root CA and the hostname matches the SAN.*

---

## Étape 4 : Le handshake dans Wireshark

Dans Wireshark, je capture sur **Adapter for loopback traffic capture** (Npcap Loopback) avec le filtre :

```
tcp.port == 4433
```

Si Wireshark n'affiche que du TCP : clic droit → **Decode As…** → port 4433 en **TLS**.

### 4.a : Handshake TLS 1.3

```bash
echo | openssl s_client -connect 127.0.0.1:4433 -servername localhost -CAfile ca/rootCA.crt -brief
```

`-servername localhost` envoie le SNI.

![Handshake TLS 1.3 vu par Wireshark](captures/05-wireshark-tls13-chiffre.jpeg)

| Paquets | Contenu |
|---|---|
| 21-23 | handshake TCP (SYN, SYN-ACK, ACK) |
| 24 | **Client Hello (SNI=localhost)** : le nom du site est visible en clair |
| 26 | **Server Hello** puis plusieurs *Application Data*. Derrière ces paquets se cachent EncryptedExtensions, **Certificate**, CertificateVerify et Finished, déjà chiffrés |
| 28 | Finished du client. Le handshake est terminé en **1 aller-retour** |
| 30-39 | données chiffrées |
| 38, 42 | fermeture TCP (FIN) |

Le *Change Cipher Spec* qu'on voit en TLS 1.3 ne sert à rien côté crypto : il est gardé pour ne pas perturber certains équipements réseau anciens.

### 4.b : Handshake TLS 1.2

```bash
echo | openssl s_client -connect 127.0.0.1:4433 -servername localhost -CAfile ca/rootCA.crt -tls1_2 -brief
```

![Handshake TLS 1.2 vu par Wireshark](captures/06-wireshark-tls12.jpeg)

| Paquets | Contenu |
|---|---|
| 32 | Client Hello (SNI=localhost) |
| 34 | **Server Hello, Certificate, Server Key Exchange, Server Hello Done** : tout est en clair, certificat compris |
| 36 | Client Key Exchange, Change Cipher Spec, Finished chiffré |
| 38 | New Session Ticket, Change Cipher Spec, Finished du serveur. Le handshake prend **2 allers-retours** |
| 40 | données chiffrées |
| 42, 45 | *Encrypted Alert* : c'est le `close_notify`, la fermeture propre de la session TLS |

### 4.c : Le certificat en clair (TLS 1.2)

En dépliant le paquet 34 (*Handshake Protocol: Certificate*), on lit tout le certificat du serveur.

![Certificat du serveur visible en TLS 1.2](captures/07-tls12-certificat-en-clair.jpeg)

Wireshark utilise les noms officiels X.509 : `id-at-commonName` = CN, `id-at-organizationName` = O, `id-at-countryName` = C.

- **issuer** : `id-at-commonName=Lab Root CA` ;
- **subject** : `id-at-commonName=localhost` ;
- **serialNumber**, **validity**, **signature (sha256WithRSAEncryption)** ;
- **RSA Public Key** : la clé publique du serveur. La clé privée ne passe jamais sur le réseau.

Le serveur n'envoie que **son** certificat, pas celui de la CA racine. C'est normal : le client doit déjà l'avoir dans son magasin de confiance.

> **À retenir :** *In TLS 1.3, everything after the ServerHello is encrypted, including the certificate; in TLS 1.2, the certificate is sent in cleartext.*

---

## Étape 5 : Déchiffrer une session TLS 1.3

Wireshark ne casse pas TLS. Il peut en revanche déchiffrer une session si l'un des deux côtés lui fournit les **secrets de session**. C'est le principe du fichier `SSLKEYLOGFILE`, utilisé pour déboguer son propre trafic.

### 5.a : Configurer Wireshark

**Éditer → Préférences → Protocols → TLS → (Pre)-Master-Secret log filename** :

```
C:\Users\abder\lab-tls-openssl\keys.log
```

### 5.b : Envoyer une requête HTTP en enregistrant les clés

Nouvelle capture dans Wireshark, puis :

```bash
printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:4433 -servername localhost -CAfile ca/rootCA.crt -keylogfile keys.log -quiet -ign_eof
cat keys.log
```

- `printf 'GET / ...'` envoie une vraie requête HTTP dans le tunnel TLS ;
- `-keylogfile keys.log` enregistre les secrets de la session ;
- `-quiet -ign_eof` affiche seulement la réponse et attend qu'elle soit complète.

![Contenu du fichier keys.log](captures/08-keys-log.jpeg)

Le fichier contient les secrets dérivés pendant le handshake : `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, puis `CLIENT_TRAFFIC_SECRET_0` et `SERVER_TRAFFIC_SECRET_0` pour les données. (Ces secrets viennent d'une session locale de test, déjà terminée.)

### 5.c : Ce que Wireshark affiche maintenant

![Session TLS 1.3 déchiffrée](captures/09-tls13-dechiffre.jpeg)

Les paquets qui s'appelaient *Application Data* ont maintenant leur vrai nom : **Encrypted Extensions, Certificate, Certificate Verify, Finished**, **New Session Ticket**, puis la requête **`GET / HTTP/1.0`** et l'alerte **Close Notify**. Le certificat, invisible avant, est lisible avec son issuer `Lab Root CA`. En bas, des onglets **Decrypted TLS** apparaissent.

Avec **clic droit → Suivre → Flux TLS**, on lit l'échange complet en clair :

![Requête HTTP et réponse déchiffrées](captures/10-flux-tls-requete-http.jpeg)

En bleu, la requête du client (`GET / HTTP/1.0`). En rouge, la réponse du serveur (`HTTP/1.0 200 ok`) avec la page d'état de `s_server`.

![Informations de session dans la réponse](captures/11-flux-tls-session.jpeg)

Dans la page d'état, on retrouve :
- **Ciphers common between both SSL end points** : les suites que le client et le serveur ont en commun. Le client propose, le serveur choisit ;
- **Supported groups : x25519, secp256r1…** : les courbes utilisées pour l'échange ECDHE ;
- **`New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`** : la suite négociée (AES-256 en mode GCM + SHA-384) ;
- **Verify return code: 0 (ok)** ;
- **no client certificate available** : le serveur ne demande pas de certificat au client. S'il le faisait, ce serait du **mTLS**.

> **À retenir :** *TLS cannot be decrypted from the traffic alone; with the session secrets (SSLKEYLOGFILE), Wireshark can decrypt the whole TLS 1.3 session. With ECDHE, even the server's private key is not enough (forward secrecy).*

---

## Problèmes rencontrés

| Problème | Cause | Solution |
|---|---|---|
| `Can't open "...psqlODBC\etc\openssl.cnf"` | variable `OPENSSL_CONF` laissée par PostgreSQL | `unset OPENSSL_CONF` |
| `bash: $'\302\226mkdir': command not found` | caractère invisible ajouté au copier-coller | coller, puis Home → Suppr avant Entrée, ou taper la commande |
| `-subj` mal interprété | Git Bash convertit `/C=FR/...` en chemin Windows | `export MSYS_NO_PATHCONV=1` |
| Wireshark n'affiche que du TCP | port 4433 non reconnu comme TLS | Decode As… → TLS |

---

## Bilan

- J'ai monté une PKI complète en local : CA racine, CSR, certificat serveur signé, vérification de la chaîne.
- J'ai vu concrètement pourquoi un client refuse un certificat signé par une CA inconnue.
- J'ai comparé TLS 1.2 et TLS 1.3 sur le réseau : en 1.3, le handshake est plus court et le certificat n'apparaît plus en clair.
- J'ai déchiffré une session TLS 1.3 avec les secrets de session, ce qui montre à la fois la limite de l'analyse réseau sur du trafic chiffré et l'intérêt de la forward secrecy.

**Pistes pour la suite :** mTLS (certificat client), CA intermédiaire, révocation (CRL / OCSP), certificat ECDSA à la place de RSA.

---

## Sécurité du dépôt

Les clés privées (`*.key`), le fichier de numéro de série (`*.srl`) et `keys.log` ne sont pas publiés, voir `.gitignore`. Les certificats (`.crt`) et la CSR sont publics par nature.