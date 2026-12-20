# Ein Hive für mehrere Standorte

Die lokale Demo unter [Einstellungen](http://127.0.0.1:8420/#settings) zeigt einen fiktiven Betrieb. Die fünf Sensoren teilen sich einen Hive. Auf den Standorten laufen nur die Sensor-Stacks mit Ködern und Forwarder. Dashboard, Empfänger, Versand und die SQLite-Datenbank liegen zusammen auf dem Hive. Den Hive kann man im Verwaltungsnetz oder auf einer eigenen Cloud-VM betreiben. Eine Portweiterleitung aus der Cloud in die Standorte ist nicht erforderlich.

| Standort | Zone | Beobachtetes Netz | Weg zum Empfänger | Optionale Daten |
| --- | --- | --- | --- | --- |
| Berlin | Büronetz | 10.42.10.0/24 | HTTPS-Proxy Berlin | Windows Security |
| Berlin | Server-DMZ | 10.42.20.0/24 | separater HTTPS-Proxy | Zeek DNS |
| Hamburg | Logistik | 10.42.30.0/24 | direkt per HTTPS | – |
| Hamburg | VPN-Zone | 10.42.40.0/24 | direkt per HTTPS | Suricata EVE |
| München | Labor-DMZ | 10.42.50.0/24 | HTTPS-Proxy Labor | – |

Beispieladressen und Domains vor dem Einsatz ersetzen. Die Demo verwendet eine temporäre Datenbank. Beim Neustart gehen Änderungen an den Beispieldaten verloren.

## Reihenfolge bei der Installation

1. **Hive starten.** Auf einer geschützten Linux-VM `./install-hive.sh` ausführen. Für die Ersteinrichtung einen HTTPS-Zugang nur aus dem Verwaltungsnetz bereitstellen. Das [Caddy-Beispiel](Caddyfile.example) setzt Caddy auf demselben Host voraus. Docker veröffentlicht den Hive nur auf Loopback. Den internen Port 8421 nie direkt im Netz freigeben.
2. **Hive & TLS.** Als Administrator die tatsächliche Platzierung auswählen. Dashboard und Empfänger erhalten verschiedene DNS-Namen auf demselben Hive. Unter Verwaltungsnetze die Quellnetze angeben, die der Reverse Proxy beim Dashboardzugriff sieht. Den Zugang durch VPN oder einen vorgeschalteten Identitätsdienst mit MFA absichern.
3. **Sensoren.** Pro VM einen Namen vergeben und den einmal angezeigten Schlüssel geschützt als `/secure/sensor-token` ablegen. Ein Sensorschlüssel erlaubt keine Anmeldung am Dashboard.
4. **Netzwerk.** Pro Standort und Zone die beobachteten Netzbereiche, die am Hive sichtbare Ausgangsadresse und optional einen Proxy mit Port erfassen. Mehrere IPs oder Netze durch Kommas trennen. Die Ausgangsadresse ist häufig eine NAT- oder Proxy-Adresse. Sie kann von der Quell-IP im Köderereignis abweichen. Jeden Sensor höchstens einer Zone zuweisen. Zum Verschieben zuerst die alte Zuordnung lösen.
5. **Caddyfile exportieren.** Unter Hive & TLS die Datei prüfen. Der Export erfordert beide Hostnamen, Verwaltungsnetze und die Ausgangsadressen aller Zonen. Das Beispiel nimmt an, dass die Gegenstelle direkt an Caddy ankommt. Hinter anderen Load Balancern muss die Netzwerkadministration die Zugriffsprüfung an die reale Kette anpassen. Caddy auf dem Hive mit `caddy validate --config Caddyfile` prüfen und in die eigene Serverkonfiguration übernehmen.
6. **Sensor installieren.** In der ausgewählten Zone den Installationsbefehl öffnen. Den Zielhost mit der freigegebenen Adresse des Hive vergleichen. Nur lokal die benötigten Dateien unter `/secure/` bereitstellen. Für den Proxy die vollständige URL als einzelne Zeile in `/secure/proxy-url` ablegen. Die Installation zuerst mit Loopback, anschließend mit der privaten Adresse der isolierten Sensor-VM testen. [Anleitung und Voraussetzungen](honeypots.md).
7. **Abnahme.** Das erste Empfangssignal und einen genehmigten Köderkontakt aus jedem vorgesehenen Netz im Dashboard prüfen. Die beobachtete IP mit der bekannten Testquelle vergleichen. Bei Betrieb über Proxy den Ausfall ohne Direktverbindung testen. Den tatsächlichen Empfang eines [Testalarms](alerts.md) prüfen. Vorhandene [passive Exporte](../sensor/README.md#passive-importe) einzeln auf Format und Aktualität prüfen.

## HTTPS-Port für Sensoren

Unter **Einstellungen → Hive & TLS** den Namen des Empfängers und den HTTPS-Port getrennt eintragen. 443 ist die Vorgabe. Bei direkter Verbindung oder entsprechender Freigabe am Proxy ist etwa 8443 möglich. Die Auswahl betrifft alle Zonen. Sie erscheint im Caddy-Export und im Installationsbefehl, beispielsweise `--hive https://ingest.example.org:8443`. Dashboard und interner Hive-Port bleiben unverändert. Der TLS-Hostname und die Zertifikatsdateien enthalten keinen Port.

Vor einem Wechsel den neuen Port auf dem Hive am Reverse Proxy einrichten und aus allen Zonen prüfen. Der [CONNECT-Proxy kann die Zielports beschränken](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6). Der Port der Proxy-URL bezeichnet die Verbindung zum Proxy selbst. Die Freigabe für den Tunnel gilt separat für das Ziel, beispielsweise `ingest.example.org:8443`. Zum Umstellen den bisherigen Empfänger mit denselben Zugriffsbeschränkungen parallel erreichbar lassen. Nach der lokalen Aktualisierung aller Sensoren deren Heartbeats und Testereignisse prüfen. Dann den alten Zugang schließen. Es gibt keinen automatischen Wechsel auf einen anderen Port.

## Zertifikate

- **Server.** Bei geeigneten DNS-Namen und erreichbarer Domainprüfung kann [Caddy automatisch Zertifikate beziehen und erneuern](https://caddyserver.com/docs/automatic-https). Alternativ vorhandene serverseitige PEM-Ketten und passende private Schlüssel als `/etc/caddy/tls/HOST.crt` und `/etc/caddy/tls/HOST.key` für beide Namen bereitstellen. Für interne Namen die Firmen-PKI verwenden. Ablauf und Erneuerung externer Dateien selbst überwachen und Caddy nach Änderungen neu laden.
- **Sensor.** Der Forwarder prüft die Serveridentität. Falls nötig umfasst das eigene CA-Bundle in `/secure/ca-bundle.pem` die Vertrauensanker für Hive und HTTPS-Proxy. Es ersetzt den Systembestand. Ein CONNECT-Proxy darf die Verbindung zum Hive nicht entschlüsseln. Bei HTTP-Proxys ist die Proxy-Anmeldung selbst unverschlüsselt.
- **Optionales mTLS.** Unter Hive & TLS aktivieren. Der [Caddy-Export](https://caddyserver.com/docs/caddyfile/directives/tls#client-authentication) verlangt dann am Empfänger ein gültiges Zertifikat einer eigens für Sensoren vorgesehenen CA aus `/etc/caddy/tls/sensor-ca.pem`. Für jede Sensor-VM ein eigenes Client-Zertifikat mit Client-Auth-Verwendung und passendem Schlüssel aus der Firmen-PKI bereitstellen. Der Installer verwendet `--client-cert` und `--client-key`. Der Proxy erhält kein Client-Zertifikat des Hive-Tunnels. Der Hive prüft unabhängig davon den Sensor-Token. Eine feste Zuordnung zwischen Zertifikat und Token gibt es nicht. Bei Verlust den Schlüssel im Dashboard widerrufen und das Zertifikat nach den Verfahren der PKI ersetzen. Der Export enthält keine eigene Sperrlistenprüfung.

## Was wird wirksam?

| Änderung | Wirkung |
| --- | --- |
| Interne Netze und bekannte Prüfgeräte | Sofort nach dem Speichern für die Auswertung und neue Alarme. Alle Zonennetze ergänzen die allgemeinen Netze im gesamten Hive. |
| Aufbewahrung | Ab der nächsten Bereinigung, stündlich und beim Start. Vor einer Verkürzung das Volume sichern. |
| Pause für Teams, Mail, Push oder KI | Serverseitig für neue Aufträge bzw. Anfragen. Bereits laufende Übertragungen können enden. Ausstehende Aufträge bleiben bis zur Wiederaufnahme oder Bereinigung erhalten. |
| Standort, Zone und Sensorzuordnung | Sofort im Dashboard. Eine Zone ist keine Berechtigungsgrenze. |
| Hive-Platzierung, Proxy, passive Importe, TLS und Adresslisten für Caddy | Gespeicherter Installationsplan. Erst das Anwenden der Exporte am jeweiligen Host ändert den Betrieb. Die Wahl der Platzierung migriert keine Datenbank. |
| Dienstvorlage für Teams, Mail, Push und KI | Wird lokal im Browser erzeugt. Am Hive in die Compose-Konfiguration übernehmen, Geheimnisse als Dateien bereitstellen und den Container neu erstellen. |

Beim ersten Speichern übernimmt SQLite die vorherigen Startwerte aus `MP_INTERNAL_CIDRS`, `MP_SCANNERS` und `MP_RETENTION_DAYS`. Danach verwaltet das Dashboard diese drei Werte. Konkurrierende Änderungen erhalten eine Versionswarnung. Das Verwaltungsprotokoll nennt die geänderten Bereiche. Private Schlüssel und Proxy-Passwörter gehören weder in Zonenfelder noch in Tickets.

Alle Benutzer desselben Hive sehen die Ereignisse aller Standorte. Die Korrelation verwendet die Quell-IP. Bei überlappenden Adressräumen mit unterschiedlichen Geräten oder getrennten Vertrauensbereichen getrennte Hives betreiben. Der Verbindungsweg zeigt den Plan, der Online-Status den tatsächlichen letzten Empfang. Ein aktueller Heartbeat beweist nicht, dass die geplanten Zertifikate und Logexporte im Einsatz sind.
