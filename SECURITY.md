# Sicherheitsmodell

[Report a vulnerability privately / Schwachstelle vertraulich melden](https://github.com/FreakyLetsFail/moneypot/security/advisories/new). Bitte Commit, betroffene Komponente, Auswirkungen und eine Beschreibung mit synthetischen Daten beifügen. Korrekturen erfolgen auf `main`.

Moneypot ist ein Pilot für eigene, freigegebene Netze. Es gab kein unabhängiges Sicherheitsaudit. Bitte keine Schwachstellendetails, Zugangsdaten oder Rohlogs in öffentliche Tickets aufnehmen. Bei einem privaten Deployment den zuständigen Betreiber über dessen vertraulichen Meldeweg informieren.

## Grenzen

- Ein Köder ist ein potenziell kompromittierter Dienst. Pro Sensor eine getrennte Linux-VM einsetzen. Ausgehend neue Verbindungen der Köder am Host und am Netzrand sperren, auch zu Cloud-Metadaten. Kein Docker-Socket im Container. [Netzplan und Test](docs/honeypots.md).
- Nur der Forwarder erhält einen Schlüssel. Er liest die Köderprotokolle und optional ausgewählte JSONL-Exporte schreibgeschützt. Ein gestohlener Schlüssel erlaubt das Einsenden falscher Ereignisse unter dieser Sensoridentität. Widerruf unter **Sensoren**. Keinerlei Fernwartung vom Hive. TLS mit Zertifikatsprüfung schützt die Übertragung. Zusätzlich zum Bearer-Schlüssel kann der [Empfänger mTLS verlangen](docs/network.md#zertifikate). TLS-Inspektion ausschließen.
- Die Sensoradresse ist keine vertrauenswürdige Aussage über den Angreifer. Quelladressen können hinter NAT liegen oder von kompromittierten Ködern erfunden sein. Moneypot löst Benachrichtigungen aus und führt keine Gegenmaßnahmen durch. Befunde mit unabhängigen Datenquellen abgleichen.
- Der Hive speichert Argon2id-Passworthashes sowie SHA-256-Digests zufälliger Schlüssel und Sitzungstoken. Sitzungen laufen nach acht Stunden ab. Secure-, HttpOnly- und SameSite-Strict-Cookies, ein erforderlicher eigener Header für schreibende Browserzugriffe und kein CORS. Kein Cross-Origin-Zugriff am Reverse Proxy aktivieren. Grundlage sind die OWASP-Empfehlungen für [Passwörter](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) und [Sitzungen](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
- Alle Konten gehören einem gemeinsamen Hive an. Nur Administratoren verwalten Konten, Sensoren und Betriebsparameter. Analysten können alle Ereignisse und Alarme lesen und die optionale KI abfragen. Die lokale Demo bietet automatischen Admin-Zugriff und gehört ausschließlich auf Loopback. Keine echten Geheimnisse eingeben.
- Eingaben sind beschränkt. Pro Prozess gelten 12 Loginversuche pro Minute und Gegenstelle, 600 Uploads pro Minute und Sensor und 5 KI-Aufrufe pro Minute und Benutzer. Hinter dem lokalen Proxy teilen sich Benutzer das Loginlimit. Zusätzliche Raten-, Verbindungs- und Größenlimits vor den Hive setzen. Für produktive Verwaltung einen geschützten Zugang mit MFA vorschalten.
- Hive-Daten, Queue und Logs liegen auf dem Datenträger im Klartext. Datenträger und Sicherungen verschlüsseln, Zugriff beschränken, Aufbewahrung festlegen und Speicherplatz überwachen. Die Bereinigung entfernt Ereignisse und Audit-Daten logisch anhand des Empfangszeitpunkts stündlich, standardmäßig nach 30 Tagen. SQLite, WAL, lokale Logs und Sicherungen können Kopien enthalten. Eine IP kann im Lauf der Zeit verschiedenen Geräten gehören.
- Die KI ist optional. Nur Zählwerte für bekannte Dienste und Zeitfenster verlassen den Hive. Das Modell hat keinen Zugriff auf die Steuerung. Antworten können falsch sein. Den konfigurierten Anbieter vor Aktivierung prüfen.

## Wartung

Die [Update-Anleitung](docs/updates.md) beschreibt den signierten Release-Kanal und dessen Grenzen. Der lokale Timer benötigt Docker-Rechte. Nur Administratoren dürfen seine Dateien oder die lokale Konfiguration ändern. Auf den Ködercontainern erzwingt ein [seccomp-Profil](https://docs.docker.com/engine/security/seccomp/) eine eingeschränkte Liste von Systemaufrufen. Es ersetzt keine eigene VM, Host-Patches oder die standortseitige Netzwerkisolation.

## Vor der Freigabe prüfen

1. Keine Köder aus dem Internet erreichbar machen. Zugriff auf den Uploadpfad auf autorisierte Sensor- und Proxy-Netze beschränken. Test ohne Schlüssel muss abgewiesen werden. Dashboard nur im Verwaltungsnetz zulassen.
2. Zertifikat und DNS-Namen prüfen. Bei Proxy-Ausfall darf der Sensor keine Direktverbindung herstellen. Lokale Queue sowie selbst erzeugtes Testereignis nach Wiederherstellung kontrollieren.
3. Rohlogs, Quoten und Netzwerkisolation mit der zuständigen Administration überprüfen. Eine grüne Sensoranzeige bestätigt nur das letzte Empfangssignal.
4. [Alarmkanäle](docs/alerts.md) mit einem Testalarm und einem Kontakt vom vorgesehenen Quellnetz prüfen. Webhook-URL, Push-Endpunkte, Schlüssel, Anmeldedaten und Sicherungen vertraulich behandeln. Push bleibt nach der Abmeldung aktiv. Nur persönliche, geschützte Geräte registrieren.
5. Die Hive-Erreichbarkeit, freien Speicher und den tatsächlichen Alarmempfang unabhängig überwachen. Ein ausgefallener Hive kann selbst keine Warnung verschicken. `/healthz` bestätigt nur, dass der HTTP-Prozess antwortet.
