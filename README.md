# Moneypot

Internal honeypot monitoring with outbound-only sensors, a shared dashboard and automatic Teams, email and Web Push alerts. [Contributions welcome](CONTRIBUTING.md).

Moneypot erkennt Kontakte mit Köderdiensten im eigenen Netz. Ein zentraler Hive führt die Ereignisse aus Büro-, Server- und VPN-Segmenten zusammen. Jeder Sensor baut die Verbindung selbst auf, direkt über HTTPS oder durch einen expliziten HTTP- oder HTTPS-Proxy. Der Hive braucht weder SSH-Zugriff noch eine Portweiterleitung zum Sensor. Die Köder sind nur für die vorgesehenen internen Netze bestimmt. Keine Weiterleitung aus dem Internet einrichten.

**Stand des Projekts** · Open-Source-Pilot für ein gemeinsames Team. Moneypot beobachtet und alarmiert. Es verändert keine Firewall-Regeln und sperrt keine Geräte. Die Docker-Images werden lokal gebaut. Lies vor dem ersten Netzbetrieb das [Sicherheitsmodell](SECURITY.md).

![Dashboard mit simulierten Ereignissen, internen Quellen und Sensorstatus](docs/dashboard.png)

## Automatische Updates und Abhängigkeiten

Nach der Erstinstallation auf der Sensor-VM `sudo ./install-updates.sh sensor` oder auf dem Hive `sudo ./install-updates.sh hive` ausführen. Der optionale Timer prüft täglich signierte Pilotfreigaben, baut neue Images und prüft nach dem Wechsel die Dienste. Vorher die [Anforderungen, Proxy-Einstellungen und Rücknahme](docs/updates.md) lesen. Für Betriebssystem und Docker bleibt das lokale Patchmanagement zuständig.

[Dependency Control](https://github.com/FreakyLetsFail/moneypot/actions/workflows/dependencies.yml) prüft Pakete und Laufzeitimages. Die Softwarestücklisten stehen als SPDX-Artefakte am jeweiligen Lauf bereit.

## Lokale Demo

Mit Python 3.13, Node.js 24 und npm im Projektordner ausführen.

```sh
./demo.sh
```

[Dashboard öffnen](http://127.0.0.1:8420). Die erste Ausführung installiert Abhängigkeiten und baut die Oberfläche. Die Demo erstellt eine temporäre Datenbank mit synthetischen Testadressen, simuliert neue Kontakte und meldet lokal automatisch ein Testkonto an. Sie nimmt keine Sensordaten entgegen. Externe Benachrichtigungen und KI bleiben aus. Unter **Interne Quellen** die Adresse mit drei kontaktierten Sensoren öffnen. Die Ereignisse zeigen, wann welche Köder angesprochen wurden. Mit Strg+C beenden. Nach Frontend-Änderungen `REBUILD=1 ./demo.sh` verwenden.

## Zonen und Einstellungen

Die [Netzwerkanleitung](docs/network.md) zeigt eine Installation mit drei Standorten, zwei DMZs und fünf Sensoren. Unter **Einstellungen** verwalten Administratoren die Zuordnung zu den Zonen, die Erkennung und die Aufbewahrung. Für die örtliche Einrichtung erzeugt der Hive passende Installationsbefehle und eine Caddy-Konfiguration. Der Assistent unter **Integrationen** erstellt eine Compose-Vorlage ohne Geheimnisse.

![Zonen und Verbindungsweg eines Sensors zum zentralen Hive](docs/settings.png)

Unter **Honeypots** stehen Dienste, Ports und Grenzen von Cowrie und OpenCanary. In der Ereignisliste öffnet das Info-Symbol die passende Erklärung. Zusätzlich können Sensoren vorhandene [Windows-, Zeek- und Suricata-Exporte](sensor/README.md#passive-importe) auswerten. Diese Importe sind standardmäßig aus.

## Aufbau

```mermaid
flowchart LR
  subgraph Sensor["Interner Sensor im isolierten Segment"]
    C["Cowrie · SSH, Telnet"] -->|lokales JSON| S["Forwarder + SQLite-Puffer"]
    O["OpenCanary · HTTP, MySQL, Redis"] -->|lokales JSON| S
  L["Optionale JSONL-Exporte"] -->|nur lesend| S
  end
  S -->|optional CONNECT| P["Standortproxy"]
  P -->|HTTPS| H["Hive · FastAPI + SQLite"]
  S -->|alternativ direkt per HTTPS| H
  B["Dashboard im Verwaltungsnetz"] -->|HTTPS| H
  H -->|automatisch| A["Teams · E-Mail · Web Push"]
  H -->|optional, nur Zählwerte| M["KI-Modell"]
```

Das [verteilte Modell von T-Pot](https://github.com/telekom-security/tpotce#distributed-deployment) ist die Vorlage. Die Köder werden aus festgelegten Basisimages und geprüften Paketversionen lokal gebaut. Moneypot ergänzt eigene Installationsskripte, einen kleinen Forwarder und einen zentralen Server. Es ist kein T-Pot-Plugin. Die Oberfläche verwendet React, TypeScript, Vite, Tailwind und eine angepasste shadcn/ui-Komponente. Der Hive liefert die gebaute Oberfläche direkt aus. So reicht ein Anwendungscontainer im Betrieb.

## Hive in der Cloud installieren

1. Einen separaten Linux-Host mit Docker Engine ab 28 und Compose v2 bereitstellen. Auf dem Host im Projektverzeichnis mit Docker-Zugriff ausführen.

   ```sh
   ./install-hive.sh
   docker compose ps
   curl -fsS http://127.0.0.1:8421/healthz
   ```

   Beim ersten Start fragt der Installer interaktiv nach dem Administrator. Daten liegen im Docker-Volume `moneypot_store`. Das Skript kann für einen erneuten Build wiederholt werden. Es erstellt keine DNS-Einträge oder Zertifikate.

2. HTTPS an einem Reverse Proxy terminieren. Der Container lauscht hostseitig nur auf `127.0.0.1:8421`. Das [Caddy-Beispiel](docs/Caddyfile.example) beschränkt den Upload auf Sensor- oder Proxyadressen und trennt ihn von der Verwaltung. Domains, Zertifikatsausstellung und Verwaltungsnetz anpassen. Den vorgeschalteten Zugang auf die tatsächlichen Quellnetze beschränken. Bei einem Load Balancer ist [remote_ip](https://caddyserver.com/docs/caddyfile/matchers#remote-ip) die Adresse der direkten Gegenstelle. Die [Uploadgrenze](https://caddyserver.com/docs/caddyfile/directives/request_body) beträgt 128 KiB. Den Authorization-Header weiterreichen und niemals protokollieren.

3. Unter `https://hive.example.org` anmelden. Unter **Benutzer** Konten für Administratoren oder Analysten anlegen. Unter **Sensoren → Sensor hinzufügen** einen Standortnamen vergeben und den einmal angezeigten Schlüssel sicher übernehmen.

## Benutzerrollen und Datenbank

Der Hive prüft die Rechte bei jedem API-Aufruf. Alle Benutzer eines Hive sehen dieselben Standorte. Für getrennte Teams oder verschiedene Vertrauensbereiche getrennte Hives verwenden.

| Berechtigung | Analyst | Administrator |
| --- | :---: | :---: |
| Sensorstatus, Ereignisse, interne Quellen und Alarme ansehen | Ja | Ja |
| Optionale KI-Analyse starten | Ja | Ja |
| Eigenes Passwort ändern und eigene Push-Geräte verwalten | Ja | Ja |
| Zonen, Installation und Erkennung verwalten | – | Ja |
| Konten anlegen und entfernen | – | Ja |
| Sensoren anlegen und Schlüssel widerrufen | – | Ja |
| Verwaltungsprotokoll lesen und Testalarm senden | – | Ja |

Der Installer fragt das erste Admin-Konto ab. Weitere Rollen werden beim Anlegen eines Kontos vergeben. Über die Initialen im Dashboard ändert jeder sein Passwort. Dabei enden andere Sitzungen und alle Push-Abos des Kontos werden entfernt. Ein Sensorschlüssel erlaubt ausschließlich das Einsenden von Ereignissen und Statusmeldungen.

SQLite läuft im WAL-Modus im Hive-Container ohne eigenen Netzwerkport. Im Volume `moneypot_store` liegen Konten mit Argon2id-Passworthashes, Sitzungen, Sensoren, Ereignisse, Alarmverlauf, Versandaufträge, Push-Abos und Verwaltungsprotokoll. Ein Hive verwendet genau einen Serverprozess. Ereignisse, Alarmverlauf und Audit-Einträge werden stündlich nach Empfangszeit bereinigt, standardmäßig nach 30 Tagen. Vor Updates den Hive stoppen, das ganze Volume verschlüsselt sichern und die Wiederherstellung testen. `docker compose down -v` löscht das Volume.

## Sensor installieren

Auf einer getrennten Linux-VM mit Bash, Python 3, Docker Engine ab 28 im Rootbetrieb und Compose v2 im Projektverzeichnis starten.

```sh
sudo ./install-sensor.sh --profile high
```

Für den ersten Loopback-Test nutzt der Befehl hohe Ports. Als Hive-Adresse den Upload-Host eingeben, etwa `https://ingest.example.org` oder `https://ingest.example.org:8443`. Der gewählte HTTPS-Port muss am Empfänger und gegebenenfalls am CONNECT-Proxy freigegeben sein. Danach den Sensor-Schlüssel und optional Proxy und CA-Bundle angeben. Der Forwarder verbindet sich nur über den gewählten Weg. Bei Verbindungsverlust puffert er bis zu 50.000 Ereignisse. Nach erfolgreicher Annahme durch den Hive werden sie lokal aus der Queue entfernt. Doppelte IDs innerhalb eines Sensors werden während der Aufbewahrung ignoriert.

| Dienst | TCP dedicated | TCP high | Honeypot |
| --- | ---: | ---: | --- |
| SSH | 22 | 2222 | Cowrie |
| Telnet | 23 | 2223 | Cowrie |
| HTTP | 80 | 8080 | OpenCanary |
| MySQL | 3306 | 3306 | OpenCanary |
| Redis | 6379 | 6379 | OpenCanary |

Zunächst sind alle Köder an Loopback gebunden. Auf dem Sensor mit `curl -fsSL http://127.0.0.1:8080/ -o /dev/null` ein Testereignis erzeugen und im Hive die Anzeige prüfen. Erst nach geprüfter Netztrennung die private IPv4-Adresse der Sensor-VM mit `--bind` setzen. Bei einer erneuten Installation alle Parameter wiederholen. Bei Neuinstallationen ohne Profil gilt `dedicated`, bei Updates bleibt das bestehende Profil erhalten. Für den Wechsel vom Test zu den Standardports ausdrücklich `--profile dedicated` angeben.

**Port 22 belegt?** Der Installer bricht vor dem Start ab. Für dedizierte Sensoren kann er OpenSSH mit `--move-ssh --management-ip 10.42.99.5` nach einer zweiten bestätigten Anmeldung auf die angegebene Verwaltungsadresse und Port 64295 verlegen. Vorher die [Voraussetzungen und Rücknahme](docs/honeypots.md#ssh-verwaltung) lesen. Der Hive ändert keine Dienste auf Sensoren.

[Netztrennung, Proxy-Datei und nichtinteraktive Installation](docs/honeypots.md) · [Puffer, Quittung und Fehlerfälle](sensor/README.md)

## Interne Quellen erkennen

Sensoren in voneinander getrennten internen Segmenten platzieren. Nur die Köderports aus den beobachteten VLANs zulassen. Einen eigenen Sensor pro Standort oder Segment benennen. Eine Quell-IP muss im Hive eindeutig sein. Bei überlappenden Adressräumen getrennte Hives verwenden, da die Zusammenführung sonst verschiedene Geräte derselben IP zuordnet. NAT vor den Ködern verfälscht die Zuordnung.

Die Standardauswahl umfasst private [IPv4-Netze](https://datatracker.ietf.org/doc/html/rfc1918#section-3) und [lokale IPv6-Adressen](https://datatracker.ietf.org/doc/html/rfc4193#section-3.1). Unter **Einstellungen → Erkennung** die tatsächlich verwendeten Bereiche eintragen. Bis zum ersten Speichern dienen die Werte der lokalen `.env` als Vorgabe. Kommagetrennte Beispiele für ein fiktives Netz folgen. Nach Änderungen `docker compose up -d` ausführen.

```dotenv
MP_INTERNAL_CIDRS=10.42.0.0/16,192.168.10.0/24,fd11:1234::/48
MP_SCANNERS=10.42.1.5,10.42.1.6
MP_RETENTION_DAYS=30
```

- **Interne Quellen** zeigt bis zu 200 IPs des gewählten Zeitraums, sortiert nach Dringlichkeit und Zeitpunkt. Alle passenden Ereignisse fließen in die Auswertung ein. Für segmentübergreifende Hinweise **Alle Sensoren** wählen. Andere Adressen bleiben im Ereignisprotokoll sichtbar.
- Pro IP gilt ein gleitendes Fenster von zehn Minuten anhand der Ereigniszeit. Zwei Sensoren, drei Anmeldeversuche oder ein einzelner Befehl, Download oder Sensoralarm ergeben jeweils einen dringenden Hinweis. Drei Dienste oder ein Anmeldeversuch werden zur Prüfung markiert. Jeder sonstige Kontakt bleibt sichtbar. Das sind anpassbare Annahmen im Code, keine sicheren Angriffsmerkmale. Die [MITRE-Beschreibung der Dienstsuche](https://attack.mitre.org/techniques/T1046/) erläutert den Hintergrund.
- Ein Klick zeigt das jüngste Fenster der höchsten Stufe mit bis zu 100 Einzelereignissen. Gerät zum Ereigniszeitpunkt anhand von DHCP, VPN, Switch- oder Endpoint-Protokollen prüfen. Ein geplantes Inventarisierungssystem und ein kompromittierter Arbeitsplatz können ähnliche Spuren erzeugen. Sichtbar sind Kontakte zu den Ködern und die ausgewählten Meldungen aktivierter Logimporte.
- `MP_SCANNERS` kennzeichnet bekannte Prüfgeräte nach Einzel-IP. Einfache Kontakte dieser Geräte bleiben nur im Ereignisprotokoll. Anmeldeversuche, Befehle, Downloads und Warnungen werden weiterhin hervorgehoben.

## Automatische Alarme

Schon der erste gemeldete Kontakt von einer internen IP löst einen Alarm aus. Die Ausnahmen für bekannte Scanner stehen oben. Auch ausgefallene Sensoren, gestörte Logquellen und die Wiederherstellung werden gemeldet. Die Alarme entstehen im Hive, unabhängig vom geöffneten Dashboard und ohne KI. Ein Angreifer, der keinen Köder berührt, kann unentdeckt bleiben.

1. [Teams Workflows, SMTP oder PWA-Web-Push einrichten](docs/alerts.md). Ohne konfigurierten Empfänger bleiben Alarme im Dashboard.
2. Unter **Alarme** gegebenenfalls das eigene Gerät für Push aktivieren. Dann als Administrator **Testalarm senden** und bei den Empfängern prüfen.
3. Einen genehmigten Zugriff von einer internen Testadresse erzeugen. Quell-IP, Sensor, Uhrzeit und Versandstatus im Dashboard abgleichen.

![Alarmverlauf und Kanäle in der lokalen Demo](docs/alarms.png)

Die Übersicht zeigt bis zu sieben Tage in 48 Zeitfenstern. Die Suche filtert die letzten 500 Ereignisse der Auswahl. Unter **Alarme** und im Verwaltungsprotokoll sind jeweils bis zu 200 Einträge sichtbar. Die Frist für die Speicherung ist davon unabhängig.

## Optionale KI-Auswertung

Für die KI einen kompatiblen Chat-Completions-Endpunkt mit HTTPS konfigurieren. Beispiel für eine lokale `compose.override.yaml`. Nur benötigte Einstellungen und Dateimounts übernehmen. Die Dateien müssen für UID 10001 lesbar sein. Nach Änderungen `docker compose up -d` ausführen.

```yaml
services:
  hive:
    environment:
      MP_AI_URL: https://model.example.org/v1/chat/completions
      MP_AI_MODEL: mein-modell
      MP_AI_KEY_FILE: /run/secrets/model-key
    volumes:
      - /etc/moneypot/model-key:/run/secrets/model-key:ro
```

Erst **Analyse → Analyse starten** sendet Zählwerte. IP-Adressen, Benutzernamen, Rohlogs und Sensorbezeichnungen bleiben lokal. Das Modell liefert Text und darf keine Aktionen ausführen.

## Tests und Mitarbeit

[Lokale Tests und Pull Requests](CONTRIBUTING.md) · [CI-Ergebnisse](https://github.com/FreakyLetsFail/moneypot/actions) · [Schwachstelle privat melden](https://github.com/FreakyLetsFail/moneypot/security/advisories/new)

Docker- und CI-Ziele sind Linux amd64 und arm64. Vor einem größeren Rollout Last, Speichergrenzen, Schlüsselrotation, Wiederherstellung, Alarmwege und Isolierung am Standort testen. Der Pilot bietet noch kein SSO und keine Hochverfügbarkeit.

## Lizenz

Eigener Code unter [MIT](LICENSE). [Cowrie](https://github.com/cowrie/cowrie) und [OpenCanary](https://github.com/thinkst/opencanary) werden separat bezogen und behalten ihre jeweiligen Lizenzen. [Hinweise zu Dashboard-Abhängigkeiten](web/public/NOTICE.txt).
