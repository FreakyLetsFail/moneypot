# Sensor

Installation auf einem eigenen Linux-Host über [install-sensor.sh](../install-sensor.sh). Vor der Freigabe der Köderports die [Netztrennung](../docs/honeypots.md) umsetzen.

Der Forwarder öffnet keinen eingehenden Port. Er liest lokal die aktiven JSON-Zeilendateien von [Cowrie](https://docs.cowrie.org/en/latest/OUTPUT.html) und [OpenCanary](https://github.com/thinkst/opencanary/blob/dedc8e3/opencanary/logger.py). Er sendet maximal 200 Ereignisse pro POST an `/api/v1/events`. Bei Leerlauf folgt nach 30 Sekunden ein leerer Batch. Ein erfolgreicher Heartbeat bestätigt die Verbindung zum Hive. Ein gestoppter Köder kann eine intakte, unveränderte Logdatei zurücklassen. Daher zusätzlich die Container und die fünf Dienste mit autorisierten Testzugriffen prüfen.

| Konfiguration | Vorgabe oder Beispiel |
|---|---|
| `HIVE_URL` | `https://hive.example.org`, ohne Pfad |
| `SENSOR_TOKEN_FILE` | `/run/secrets/sensor_token`, ein individueller Schlüssel je Sensor |
| `PROXY_URL_FILE` | Optional, Datei mit einer Zeile wie `https://proxy.example.org:8443`. Zugangsdaten bei Bedarf URL-kodiert als `user:pass@` vor dem Hostnamen einfügen. |
| `CA_FILE` | Optional, eigenes PEM-Trust-Bundle für Hive und ggf. HTTPS-Proxy. Ersetzt den Systemvertrauensspeicher. |
| `COWRIE_LOG` | `/logs/cowrie/cowrie.json` |
| `OPENCANARY_LOG` | `/logs/opencanary/opencanary.log` |
| `CLIENT_CERT_FILE`, `CLIENT_KEY_FILE` | Optional, gemeinsames PEM-Zertifikatspaar für die Client-Authentifizierung beim Hive |
| `WINDOWS_LOG` | Optional, `/imports/windows/events.jsonl` |
| `ZEEK_LOG` | Optional, `/imports/zeek/dns.jsonl` |
| `MP_CANARY_DOMAINS` | Bei aktiviertem Zeek-Import erforderlich, etwa `lure.example.org,archive.example.org` |
| `SURICATA_LOG` | Optional, `/imports/suricata/eve.jsonl` |

Der Sensor verwendet TLS ab 1.2 mit Zertifikatsprüfung. [HTTP- und HTTPS-Proxys](https://urllib3.readthedocs.io/en/stable/advanced-usage.html#http-and-https-proxies) nutzen CONNECT. Für Proxy-Zugangsdaten HTTPS verwenden, da bei einem HTTP-Proxy der CONNECT-Header unverschlüsselt ist. Ohne Proxy-Datei ist alternativ `PROXY_URL` möglich, dann ohne Zugangsdaten. Die üblichen Proxy-Umgebungsvariablen werden ignoriert. Keine Weiterleitungen und kein direkter Ausweichpfad bei Ausfall eines konfigurierten Proxys. TLS-Inspektion für den Hive ausschließen, da ein entschlüsselnder Proxy den Sensor-Key lesen könnte.

### Optionale gegenseitige TLS-Authentifizierung

Für mTLS beim Installieren `--client-cert` mit der PEM-Zertifikatskette und `--client-key` mit dem zugehörigen unverschlüsselten privaten PEM-Schlüssel übergeben. Den Schlüssel wie den Sensor-Key schützen. Am HTTPS-Endpunkt des Hive die Prüfung der Client-Zertifikate gegen die eigene Client-CA aktivieren. Der Sensor sendet weiterhin seinen individuellen Bearer-Key. Ein fehlender Partner oder ein unlesbares Paar verhindert den Start. Für die TLS-Verbindung zum HTTPS-Proxy verwendet der Sensor einen getrennten Kontext ohne Client-Zertifikat. Ein transparenter TLS-Aufbruch muss ausgeschlossen bleiben.

## Passive Importe

Die drei zusätzlichen Quellen sind standardmäßig deaktiviert. Auf dem Sensor liest der Forwarder bei Aktivierung lokale Exporte aus separaten schreibgeschützten Verzeichnissen. Das eigene Logsystem muss die Dateien bereitstellen und fortschreiben. Der Forwarder meldet sich an keinem Verzeichnisdienst an, fragt keine DNS-Namen ab und schneidet keinen Netzverkehr mit. Die Verbindungsdaten zum Hive und gegebenenfalls Proxy werden weiterhin wie üblich aufgelöst.

| Installationsoption | Datei unter `/var/lib/moneypot-sensor/imports/` | Auslöser |
|---|---|---|
| `--windows` | `windows/events.jsonl` | [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) Anmeldefehler als `ad-login`, [4740](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740) Kontosperre als `ad-lockout`, [4771](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771) fehlgeschlagene Kerberos-Vorauthentifizierung als `ad-kerberos` |
| `--zeek --canary-domains lure.example.org` | `zeek/dns.jsonl` | [Zeek-DNS](https://docs.zeek.org/en/current/logs/dns.html) mit exakt passendem `query` als `dns-canary` |
| `--suricata` | `suricata/eve.jsonl` | [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) mit `event_type=alert` als `ids` |

Jede Zeile enthält ein UTF-8-JSON-Objekt mit abschließendem Zeilenumbruch. Pro Datei folgt hier eine synthetische Beispielzeile in Tabellenreihenfolge.

```jsonl
{"EventID":4625,"IpAddress":"10.40.0.5","TimeCreated":"2025-01-03T00:00:00Z"}
{"ts":1735862400.0,"id.orig_h":"10.40.0.5","id.resp_p":53,"query":"lure.example.org"}
{"timestamp":"2025-01-03T00:00:00Z","event_type":"alert","src_ip":"10.40.0.5","dest_port":443}
```

- **Windows** akzeptiert auch `Event.System` mit `Event.EventData` sowie `winlog.event_id`, `winlog.event_data.IpAddress` und `@timestamp`. Das Event 4740 enthält häufig nur den Rechnernamen. Ein Export ohne Quell-IP wird übersprungen. Für 4740 kann das exportierende System eine verifizierte Client-IP als `source.ip` ergänzen. Der Forwarder löst keine Rechnernamen aus Logs auf.
- **Zeek** vergleicht maximal 128 kommagetrennte ASCII-Namen unabhängig von der Großschreibung. Ein abschließender Punkt ist zulässig. Keine Platzhalter oder impliziten Subdomains. Ohne gültige Namensliste verweigert ein aktivierter Zeek-Import den Sensorstart. Die Quell-IP kann einem zwischengeschalteten Resolver gehören.
- **Suricata** liefert die beobachtete Paketquelle. Die Richtung der Kommunikation und die Bedeutung der Warnung im ursprünglichen IDS prüfen. Bei Antworten kann die Quelle der antwortende Server sein.
- Alle drei Quellen erzeugen ausschließlich `kind=alert`. Die Zahl `0` steht bei Windows und portlosen IDS-Meldungen für einen unbekannten Zielport. Zeek verwendet `id.resp_p`, ersatzweise 53. Konten, Rechnernamen, DNS-Namen, Antwortdaten, IDS-Regeltexte und Paketinhalte werden weder in die Warteschlange übernommen noch übertragen.
- Nur aktivierte Importe durchlaufen die Dateiprüfung. Bei passiven Quellen gibt es keine Prüfung auf aktive Listener oder laufende Exportprozesse. Eine stille, intakte Datei kann daher auch auf einen unterbrochenen Export hindeuten. Das exportierende System separat überwachen. Für große Datenströme bereits beim Export auf relevante Ereignisse reduzieren.

## Meldungen und Ausfälle

- Interne IPv4- und IPv6-Adressen bleiben erhalten. IPv4-Adressen im IPv6-Format wie `::ffff:10.1.2.3` erscheinen als `10.1.2.3`. Ein Kontakt ist ein Prüfhinweis. NAT und vorgeschaltete Dienste können die tatsächliche Quelle verdecken.
- Bei unbekannten, formal gültigen Cowrie- und OpenCanary-Typen mit Quelladresse und Zeitstempel verwendet der Forwarder `alert`. Für nicht zugeordnete OpenCanary-Dienste verwendet er `unknown`. Ereignisnamen, Eingaben, URL-Parameter, Anmeldedaten oder Befehle gelangen dabei nicht zum Hive. Routinemeldungen wie Start, Protokollversion und Sitzungsende zählen nicht als weitere Kontakte.
- Fehlt eine Datei, ist sie unlesbar oder enthält ein neuer Leseabschnitt ausschließlich unbrauchbare Daten, beginnt eine Wartezeit. Für die erste erfolgreiche Prüfung nach dem Start sind das 120 Sekunden, bei einer zuvor lesbaren Quelle 30 Sekunden. Anhaltende Probleme erscheinen als `unavailable` mit den betroffenen Quellnamen im nächsten Upload. Änderungen lösen auch ohne Ereignisse eine Übertragung aus. Sind alle Quellen wieder in Ordnung, entfällt das Feld. Kurze Unterbrechungen bleiben lokal.
- In Compose prüft der Docker-Healthcheck alle 15 Sekunden die lokalen TCP-Listener und hinterlegt bei Erfolg eine Zeitmarke. Der Forwarder prüft mit `MP_LISTENER_HEALTH=1` auch deren Alter. Ab 60 Sekunden greift dieselbe Wartezeit wie bei einer fehlenden Logdatei. Ein ausgefallener Köder kann so auch bei stiller Logdatei auffallen.
- Eine unveränderte, lesbare Logdatei ist bei ruhigem Netz normal. Nach Formatfehlern eine gültige neue Zeile abwarten. Bei fehlenden Meldungen Dateinamen, Gruppenzugriff, Ausgabe-Plugins und Systemuhr kontrollieren.

## Betrieb und Grenzen

- Der Forwarder überträgt UUID, UTC-Zeit, Quell-IP, Zielport, Dienst, Honeypot und Ereignisart. Die mitgelieferten Ausgabe-Plugins reduzieren die Logdaten bereits im jeweiligen Köder. Ältere Rohlogs oder eigene Konfigurationen können Zugangsdaten enthalten. Altdaten nach der Migration prüfen und gemäß den betrieblichen Vorgaben löschen. Zugriff, Speicherdauer und Plattenplatz lokal begrenzen. Auch die Warteschlange enthält IP-Adressen im Klartext.
- Leseposition und Ereignisse werden zusammen in `/var/lib/moneypot/queue.sqlite3` gespeichert. Nach einem Neustart behalten offene Ereignisse ihre IDs. Erst HTTP 200 mit passender Anzahl in `accepted` bestätigt den Batch. Fehler führen zu Wiederholungen mit wachsendem Abstand bis 60 Sekunden. Bei dauerhaftem HTTP 401 den Sensor-Key prüfen. Für einen Wechsel zu einem anderen Hive eine frische Warteschlange und frische Logverzeichnisse verwenden.
- Bei mehr als 50.000 gepufferten Ereignissen verwirft der Forwarder die ältesten mit einer Warnung. Vor der ersten Erfassung rotierte Logzeilen, ungültige Zeilen, Zeilen über 64 KiB und Ereignisse ohne verwertbare Metadaten können fehlen. Die Container-Uhren synchron halten. Zeitstempel vor 2000 oder über fünf Minuten in der Zukunft werden verworfen.
- Logs ansehen mit `sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml logs --tail 50 sensor`.

## Tests

Im Ordner `sensor` mit Python 3.12+ und OpenSSL ausführen. Die Transporttests erzeugen temporäre Zertifikate und kontaktieren ausschließlich Loopback.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.txt
.venv/bin/python -m unittest -v
```
