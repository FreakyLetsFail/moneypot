# Interne Köder in einem isolierten Netzsegment

Moneypot beobachtet, welche Geräte Kontakt zu eigens bereitgestellten Ködern aufnehmen. Ein Kontakt allein beweist keinen Angriff. Moneypot verändert weder die Erreichbarkeit der Quelle noch bestehende Regeln der Standortfirewall.

Für jeden Standort oder jedes beobachtete Segment eine eigene Linux-VM in einem freigegebenen internen Netz verwenden. Der Sensor sendet Ereignisse ausgehend über HTTPS an den Hive. Er nimmt keine Befehle vom Hive entgegen. Nur der lokale Installer kann auf Wunsch die bestehende SSH-Verwaltung der VM umstellen. Keine Portweiterleitung aus dem Internet einrichten.

## Was wird sichtbar?

| Dienst | TCP dedicated | TCP high | Beobachtung |
| --- | ---: | ---: | --- |
| [Cowrie](https://github.com/cowrie/cowrie/tree/484021d) SSH | 22 | 2222 | Verbindung und Anmeldeversuch |
| Cowrie Telnet | 23 | 2223 | Verbindung und Anmeldeversuch |
| [OpenCanary](https://pypi.org/project/opencanary/0.9.10/) HTTP | 80 | 8080 | Anfragen und Anmeldeversuche an der simulierten Weboberfläche |
| OpenCanary MySQL | 3306 | 3306 | Verbindung und Anmeldeversuch |
| OpenCanary Redis | 6379 | 6379 | Vom Köder gemeldete Befehlsereignisse |

Die Kombination deckt Fernzugriffe und typische interne Dienste ab. Cowrie weist Anmeldungen ab. SFTP und SSH-Weiterleitung sind aus. Ein genehmigter Test gegen HTTP kann durch die Weiterleitung zur Anmeldeseite zwei Ereignisse auslösen. Bei Redis kann ein Verbindungsaufbau ohne Protokolldaten unbemerkt bleiben. Der Sensor führt keinen Paketmitschnitt durch. Weitere Hinweise aus dem Netz können über lokale Logexporte einfließen.

Die Quell-IP ist die aus Sicht des Köders beobachtete Adresse. NAT, Reverse Proxys oder Docker-Bridges können sie verändern. Bei Loopback-Tests ist oft nur die Adresse einer Docker-Bridge sichtbar. Bei der Inbetriebnahme einen autorisierten Testzugriff aus dem vorgesehenen Netz mit der tatsächlichen Quell-IP vergleichen. Inventarscanner und Wartungstests bei der Auswertung berücksichtigen.

## Voraussetzungen

- Linux amd64 oder arm64, Bash, Python 3, GNU Coreutils, `flock` aus util-linux, lokale [Docker Engine ab 28](https://docs.docker.com/engine/network/port-publishing/) im Rootbetrieb ohne UID-Umsetzung sowie ein aktuelles Compose-Plugin mit `--wait-timeout` und aktivem seccomp.
- Vertrauenswürdiger, vor Änderungen geschützter Checkout. Die Dateien in `decoys/` müssen für die Container lesbar sein (Dateien 0644, Verzeichnisse 0755). Die Konfiguration enthält keine Schlüssel.
- Für Downloads und Builds bei Bedarf [Docker-Proxy](https://docs.docker.com/engine/daemon/proxy/) und BuildKit gesondert einrichten. Der beim Installer angegebene Proxy gilt für die Telemetrie.
- Pro Installation ein eigener Hive-Schlüssel, synchronisierte Uhr und ein HTTPS-Uploadhost mit gültigem Zertifikat.

## SSH-Verwaltung

Neue Installationen verwenden `dedicated`. Das Profil `high` eignet sich für Tests oder wenn ein anderer Dienst einen Standardport benötigt. Ein Update ohne Profil übernimmt die bisherige Belegung, auch bei alten Installationen ohne Portvariablen. In beiden Profilen bleiben die internen Containerports gleich. Neue Ereignisse enthalten den veröffentlichten Hostport. Bereits gepufferte Ereignisse behalten ihren Port. Vor dem Wechsel die Warteschlange und ausstehende Logeinträge abarbeiten lassen.

Am besten eine eigene Management-IP im Verwaltungs-VLAN oder VPN verwenden. Den Zugriff auf OpenSSH vorab auf die Adminsysteme begrenzen. Ein hoher Port allein ist kein Zugriffsschutz. Nur für die Köder erreichbare Segmente dürfen das Managementnetz nicht erreichen. Der Installer ändert keine Firewall-Regeln und legt keine IP-Adressen an.

**Einmalige Umstellung.** Nur für dedizierte VMs mit funktionierendem Konsolenzugriff, aktivem `ssh.service` oder `sshd.service`, systemd, `ss`, OpenSSH auf Port 22 mit Standardbindung und eingebundenem Verzeichnis `/etc/ssh/sshd_config.d/`. Bei Socket-Aktivierung (z. B. `ssh.socket`), abweichenden Listenern oder fehlenden Voraussetzungen die SSH-Bindung über die lokale Systemverwaltung vorbereiten oder `high` nutzen. Für die Umstellung müssen die Management-IP schon auf der VM vorhanden und der Zielport erreichbar sein. Bei SELinux auch die Portfreigabe für OpenSSH vorab prüfen.

```bash
sudo ./install-sensor.sh --profile dedicated --bind 10.42.20.21 \
  --move-ssh --management-ip 10.42.99.5 --management-port 64295 \
  --hive https://ingest.example.org:8443 --token-file /secure/sensor-token
```

1. Den Befehl an den Standort anpassen, bei Bedarf Proxy, CA und mTLS ergänzen. Die Verwaltungsadresse ist die **lokale IP der VM**. OpenSSH darf dieselbe IP wie der Köder verwenden, wenn das Netz nur Administratoren auf den Verwaltungsport lässt. Mit separater IP ist auch `--management-port 22` möglich. Sonst einen freien Port von 1024 bis 65535 außer 3306 und 6379 wählen. Standard ist 64295.
2. Die bestehende Sitzung offen lassen. Nach der Zustimmung sichert der Installer die SSH-Konfiguration unter `/etc/moneypot-sensor/moneypot-ssh-*`. Er prüft die Konfiguration mit `sshd`, ergänzt vorübergehend den neuen Listener und lässt Port 22 zunächst bestehen.
3. Innerhalb von vier Minuten von einem Verwaltungsgerät eine zweite SSH-Sitzung zum angezeigten Ziel öffnen. Den Hostschlüssel über einen vertrauenswürdigen Weg prüfen und den angezeigten Bestätigungsbefehl mit sudo dort ausführen. Er prüft die zugehörige SSH-Verbindung auf dem Sensor. Erst danach bindet OpenSSH ausschließlich an die gewählte IPv4-Adresse und den Verwaltungsport. Auch bisherige IPv6-Listener entfallen. Anschließend startet Docker die Köder.
4. Eine neue Anmeldung prüfen und beide Sitzungen erst danach schließen. Bei späteren Installationen `--move-ssh`, `--management-ip` und `--management-port` weglassen. Ein Profilwechsel stellt SSH nicht automatisch zurück.

**Rücknahme.** Bei einem Abbruch oder Startfehler versucht der Installer, die eigene SSH-Ergänzung zu entfernen und die ursprünglichen Listener zu laden. Ein unabhängiger systemd-Timer löst nach acht Minuten dieselbe Prüfung aus, falls der Installer ausfällt. Er übersteht keinen Neustart. Die Rücknahme betrifft nur SSH. Die Docker-Installation kann eine erneute Einrichtung erfordern. Im Fehlerfall die VM-Konsole verwenden, den Sensor-Stack stoppen, die Sicherung prüfen, nur die von Moneypot angelegte Datei `/etc/ssh/sshd_config.d/00-moneypot.conf` entfernen und nach erfolgreichem `sudo sshd -t` den SSH-Dienst neu laden. Vor einem erneuten Start Portbelegung prüfen. `--no-start` kann nicht mit `--move-ssh` kombiniert werden.

## Installation und Funktionstest

1. Im Hive einen Sensor anlegen und den einmal angezeigten Schlüssel sicher übernehmen.
2. Im Projektverzeichnis für den ersten Test `sudo ./install-sensor.sh --profile high` aufrufen. Hive-Adresse inklusive `https://`, Sensor-Key und bei Bedarf Proxy-URL und PEM-Dateipfad eingeben. Die fünf Ports sind zunächst ausschließlich an `127.0.0.1` gebunden.
3. Im Hive das letzte Empfangssignal prüfen. Mit `curl -fsSL http://127.0.0.1:8080/ -o /dev/null` ein Testereignis erzeugen und die HTTP-Anzeige im Hive kontrollieren. Der Heartbeat bestätigt die Verbindung zum Forwarder. Die lokalen Docker-Healthchecks prüfen die Listener und die Verfügbarkeit der Metadatendateien ohne Testverkehr.
4. Erst nach geprüfter Netztrennung den Installer mit `--profile dedicated --bind` und der konkreten privaten IPv4-Adresse der Sensor-VM erneut ausführen. Er akzeptiert nur Loopback und [RFC-1918-Adressen](https://datatracker.ietf.org/doc/html/rfc1918#section-3). Keine Wildcard und keine öffentliche Adresse verwenden.

Für automatisierte Installationen je eine Zeile in geschützten Dateien angeben. Ohne `--proxy-file` verbindet sich der Sensor bei Verwendung von `--token-file` direkt. Das Beispiel prüft und speichert nur die Konfiguration. Zum Start `--no-start` weglassen.

```bash
sudo ./install-sensor.sh --hive https://ingest.example.org \
  --token-file /secure/sensor-token --proxy-file /secure/proxy-url \
  --ca /secure/ca-bundle.pem --bind 10.40.20.21 --no-start
```

Der Proxy muss CONNECT zum Hive erlauben. Eine Beispieladresse ist `https://proxy.example.org:3128`. Sonderzeichen in Zugangsdaten URL-kodieren. Bei HTTP-Proxys ist der Weg zum Proxy selbst unverschlüsselt, einschließlich etwaiger Basic-Anmeldedaten. Für den Hive ist TLS verbindlich. Ein eigenes PEM-Bundle ersetzt den Standardvertrauensspeicher und muss alle nötigen Vertrauensanker für Hive und ggf. HTTPS-Proxy enthalten. TLS-Inspektion könnte den Schlüssel offenlegen. Den Hive deshalb von der Entschlüsselung ausnehmen.

### Optionales Client-Zertifikat für mTLS

Für mTLS muss der HTTPS-Endpunkt des Hive die Client-Zertifikate prüfen. Der Sensor-Key bleibt erforderlich. Zusätzlich zum gewählten Installationsaufruf beide Optionen verwenden, etwa `--client-cert /secure/sensor.pem --client-key /secure/sensor.key`. Das Zertifikat und ggf. die Zwischenzertifikate stehen in der ersten PEM-Datei, das Sensorzertifikat an erster Stelle. Die zweite Datei enthält den zugehörigen unverschlüsselten privaten PEM-Schlüssel. Die Quelldateien vor unbefugtem Zugriff schützen.

Der Installer prüft mit OpenSSL das Ablaufdatum und die Übereinstimmung des Schlüsselpaars. Er legt geschützte Kopien unter `/etc/moneypot-sensor/secrets` ab. Nur der Forwarder bekommt diese Dateien. `--ca` regelt weiterhin das Vertrauen in Serverzertifikate. Nach Erneuerung des Client-Zertifikats die Installation mit allen gewünschten Optionen wiederholen.

### Optionale Logimporte

Windows, Zeek und Suricata laufen außerhalb dieses Stacks. Der Sensor liest bei Bedarf deren lokale Exporte. Alle drei Importe sind standardmäßig aus und lassen sich einzeln zuschalten. Sie erfordern keine zusätzlichen Listener.

| Option | Datei unter `/var/lib/moneypot-sensor/imports/` |
| --- | --- |
| `--windows` | `windows/events.jsonl` |
| `--zeek --canary-domains lure.example.org,archive.example.org` | `zeek/dns.jsonl` |
| `--suricata` | `suricata/eve.jsonl` |

1. Den Installer zunächst mit den gewünschten Optionen und `--no-start` aufrufen. Er legt nur die ausgewählten Importverzeichnisse an. Für Zeek bis zu 128 exakte DNS-Namen durch Kommas trennen, ohne Platzhalter oder Leerzeichen.
2. Einen vertrauenswürdigen lokalen Exportdienst die jeweilige Datei fortschreiben lassen. Er benötigt Zugriff auf das rootgeschützte Verzeichnis. Die Datei für Gruppe `10001` lesbar halten, etwa mit Eigentümer `root:10001` und Modus `0640`. Bei Rotation nur die Datei wechseln und Sicherungen außerhalb des eingebundenen Verzeichnisses aufbewahren. Symlinks, Hardlinks, Geräte, Pipes und andere Dateien im Importverzeichnis sind unzulässig.
3. Den Installer mit denselben Optionen ohne `--no-start` aufrufen. Nur der Forwarder erhält die gewählten Verzeichnisse schreibgeschützt. Pro Zeile ein UTF-8-JSON-Objekt mit abschließendem Zeilenumbruch verwenden. Die [Formatbeispiele und Filter](../sensor/README.md#passive-importe) beschreiben die unterstützten Ereignisse.
4. Eingehende Ereignisse und Quellstatus im Hive kontrollieren. Fehlende, unlesbare oder beschädigte Dateien können eine Störung auslösen. Eine lesbare, aber nicht mehr aktualisierte Datei erkennt der Sensor nicht als Exportausfall. Deshalb auch den Exportdienst überwachen.

Die externen Exportdateien können vertrauliche Felder enthalten. Bereits beim Export auf benötigte Daten begrenzen und eine eigene Aufbewahrungsfrist festlegen. Der Installer löscht die Dateien beim Deaktivieren eines Imports nicht. Bereits gepufferte Ereignisse bleiben für die Übermittlung vorgemerkt.

## Isolation am Standort

Beide Köder erhalten ein eigenes [seccomp-Profil](../decoys/seccomp.json). Es erlaubt IPv4-TCP-Listener und Antworten auf bestehende Verbindungen. Der Systemaufruf `connect`, Datagramm-Sockets und alternative Sendewege wie `sendmsg` und `io_uring` fehlen in der Freigabeliste. Die Beschränkung gilt für die Köder. Der Forwarder benötigt weiterhin seinen separaten ausgehenden HTTPS-Zugang. Mit `sudo bash tests/check-isolation.sh` lassen sich die laufenden Container lokal prüfen. Das Profil kann Datenübertragung über eine bereits angenommene Verbindung nicht verhindern. Die Netztrennung bleibt erforderlich.

Die folgenden Eigenschaften müssen am Standort bereits gegeben sein. Docker-Bridges allein garantieren keine Isolation. [Veröffentlichte Docker-Ports können lokale Firewall-Regeln umgehen](https://docs.docker.com/engine/network/packet-filtering-firewalls/).

- Nur das vorgesehene interne Segment erreicht die Köder. Die Hostverwaltung liegt in einem eigenen Administrationsnetz.
- Die Köder auf `mp-cowrie` und `mp-canary` können auf eingehende Verbindungen antworten. Sie können selbst keine neuen Verbindungen zu Hostdiensten, anderen Sensoren, Produktionssystemen, Cloud-Metadaten oder ins Internet aufbauen.
- Der Forwarder auf `mp-uplink` erreicht nur den vorgesehenen Proxy oder direkt den Hive auf dem gewählten HTTPS-Port (standardmäßig TCP 443) sowie die erforderliche interne DNS-Auflösung. Bei Proxybetrieb ist der Hive nicht direkt erreichbar. Auch IPv6 berücksichtigen.

## Betrieb und Datenschutz

```bash
sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml ps
sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml logs --tail 30 sensor
```

Zum Stoppen `sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml down` verwenden. Für Updates und neue Schlüssel den Installer mit allen Parametern erneut ausführen. `--no-start` ersetzt nur die Dateien. Erst beim Neuerstellen der Container werden Änderungen wirksam. Beim Wechsel der Sensoridentität die Queue zuerst leeren lassen. Alte Schlüssel im Hive widerrufen.

Die Ausgabemodule reduzieren Ereignisse vor dem Schreiben auf Zeit, Quell-IP, Ereignistyp, ggf. Protokoll und Zielport. Sie übernehmen keine Benutzernamen, Passwörter, URLs oder Befehlsinhalte. Die Docker-Konsolen der Köder werden nicht gespeichert. Der Forwarder erhält nur Lesezugriff auf die Metadaten. Nur er bekommt das geschützte Verzeichnis `/etc/moneypot-sensor/secrets`.

Unter `/var/lib/moneypot-sensor/{cowrie,opencanary}` rotiert pro Köder eine Datei bei 4 MiB mit einer Sicherung. Diese Größenbegrenzung ist keine zeitbasierte Löschfrist. IP-Adressen sind sowohl dort als auch in der [lokalen Warteschlange](../sensor/README.md) im Klartext enthalten. Aufbewahrung, Zugriff, Verschlüsselung und Quoten am Standort festlegen. Bei schneller Rotation oder einem Ausfall des Forwarders können ungelesene Ereignisse verloren gehen. Nach einem Upgrade von älteren Pilotversionen bestehende Rohlogs einschließlich Sicherungen gesondert prüfen und nach den lokalen Vorgaben bereinigen. Der Installer löscht keine vorhandenen Ereignisse.
