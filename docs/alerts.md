# Benachrichtigungen einrichten

Der Hive legt Alarme und Versandaufträge gemeinsam mit dem Ereignis in SQLite ab. Auch ohne externe Dienste zeigt **Alarme** die letzten 200 Einträge. Nur zum Zeitpunkt des Alarms aktive Ziele erhalten einen Versandauftrag. Teams und E-Mail sind gemeinsame Ziele für das ganze Team. Push wird pro Gerät eingeschaltet. Die Demo verschickt nichts.

## Einrichtung auf dem Hive

1. Unter **Einstellungen → Integrationen → Dienste einrichten** eine Vorlage erzeugen oder das folgende Beispiel verwenden. Im Projektverzeichnis auf dem Linux-Host die [Beispieldatei](compose.alerts.example.yaml) als `compose.override.yaml` übernehmen. Vorhandene Einstellungen zusammenführen. Für ungenutzte Kanäle sowohl Variablen als auch zugehörige Mounts entfernen.
2. Die unten beschriebenen Dateien außerhalb des Projekts in einem geschützten Verzeichnis anlegen. Nur dem Betreiber und der Container-UID 10001 Lesezugriff geben, etwa mit Eigentümer root und Gruppe 10001 bei Modus 0640 auf einem dedizierten Host. Keine Zugangsdaten in Git, Kommandozeilen oder öffentliche Tickets übernehmen.
3. Nur die benötigten ausgehenden Verbindungen vom Hive freigeben. Der optionale Sensorproxy gilt für die Verbindung Sensor → Hive. Der Benachrichtigungsdienst benötigt selbst Zugang zu den jeweiligen Diensten.
4. Einstellungen prüfen und den Container neu erstellen. Änderungen am Dateiinhalt erfordern ebenfalls einen Neustart mit aktualisierten Mounts.

```sh
docker compose config --quiet
docker compose up -d --force-recreate --wait hive
```

## Microsoft Teams

Einen [Teams-Workflow](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook?tabs=dotnet) mit dem Trigger „When a Teams webhook request is received“ und einer Aktion zum Posten einer Adaptive Card in den vorgesehenen Kanal einrichten. Eine Vertretung als weiteren Besitzer eintragen. Der Hive sendet eine Nachricht mit einer Adaptive Card als Anhang per HTTPS POST.

Die vollständige signierte Callback-URL als einzelne Zeile in `/etc/moneypot/teams-url` speichern. Unterstützt sind Hosts unter `.logic.azure.com` und `.api.powerplatform.com` ohne Umleitung. Der Workflow muss die URL ohne zusätzliche OAuth-Anmeldung akzeptieren. Jeder mit dieser URL kann den Workflow auslösen. Diesen Kanal nur verwenden, wenn das zu den Vorgaben der Organisation passt. Bei Offenlegung URL erneuern und Container neu erstellen.

## E-Mail

SMTP-Host, Absender und eine einzelne Zieladresse eintragen. Für mehrere Empfänger einen internen Verteiler nutzen. `starttls` verlangt ein erfolgreiches TLS-Upgrade vor der Anmeldung, standardmäßig auf Port 587. Für implizites TLS `tls` und Port 465 wählen. Die Zertifikatsprüfung ist aktiv. Siehe [SMTP mit Python](https://docs.python.org/3/library/smtplib.html).

Das Passwort als einzelne Zeile in `/etc/moneypot/smtp-password` speichern. Bei einem autorisierten Relay ohne Anmeldung `MP_SMTP_USER`, `MP_SMTP_PASSWORD_FILE` und den Passwort-Mount entfernen. Eine unverschlüsselte Zustellung vom Hive zum Relay ist nicht vorgesehen.

## Web Push für die PWA

Für den Hive einmalig einen eigenen privaten P-256-Schlüssel anlegen. Diesen Befehl als Betreiber in einem geschützten Verzeichnis auf dem Hive ausführen. Einen vorhandenen Schlüssel weiterverwenden.

```sh
umask 077
test -e /etc/moneypot/vapid.pem || openssl genpkey -algorithm EC \
  -pkeyopt ec_paramgen_curve:prime256v1 -out /etc/moneypot/vapid.pem
```

Anschließend Leserechte wie oben setzen. Als `MP_VAPID_SUBJECT` eine erreichbare Kontaktadresse mit `mailto:` angeben. Das Dashboard unter HTTPS öffnen, unter **Alarme** Web Push aktivieren und im Browser zustimmen. Auf manchen Mobilgeräten ist die Installation als Web-App erforderlich. Unterstützt werden die in [hive/alerts.py](../hive/alerts.py) freigegebenen Push-Endpunkte von Google, Mozilla und Apple. Browser und Gerät müssen den jeweiligen Push-Dienst erreichen können.

Pro Konto sind bis zu acht Geräte möglich. [Push-Abos](https://developer.mozilla.org/en-US/docs/Web/API/PushSubscription) sind vertraulich. Benachrichtigungen funktionieren je nach Browser und Betriebssystem auch bei geschlossenem Tab und bleiben nach dem Abmelden aktiv. Auf dem Sperrbildschirm erscheint ein allgemeiner Hinweis. Beim Gerätewechsel unter **Alarme** das Gerät oder alle eigenen Abos entfernen. Passwortwechsel und Kontolöschung entfernen die Abos ebenfalls. Bei einem Schlüsselwechsel die Geräte erneut registrieren.

## Abnahme und Fehlerfälle

- Als Admin unter **Alarme → Testalarm senden** bestätigen. Der Test geht an **alle** eingerichteten Ziele. Den Eingang am Gerät, im Postfach und im Teams-Kanal prüfen. „Gesendet“ bestätigt nur die Annahme durch den Transportdienst. Bei Teams zusätzlich den Ausführungsverlauf des Workflows prüfen.
- Von einer freigegebenen internen Testadresse einen Köder ansprechen. Die Meldung enthält die Alarmart und eine Referenz wie `#42`. Im Dashboard nach dieser Nummer suchen und die IP prüfen. Der Server versendet keine Quell-IP, Sensorbezeichnung oder Nutzdaten in den Benachrichtigungen.
- Normale Kontakte bekannter Scanner und Quellen außerhalb der internen Netzbereiche und Zonennetze erzeugen keine Kontaktalarme. Gleiche Quelle, Sensor, Dienst und Alarmart werden ab dem ersten Eingang 60 Sekunden zusammengefasst. Ein Anmeldeversuch ist eine eigene Alarmart.
- Nach 120 Sekunden ohne Empfangssignal meldet der Hive zuvor verbundene Sensoren als offline. Zusätzlich meldet der Forwarder ausgefallene Logquellen und Listener zeitverzögert. Die Rückkehr wird protokolliert. Einen neu angelegten Sensor beim ersten Verbindungsaufbau ausdrücklich prüfen.
- Pro Kanal verarbeitet eine eigene Hintergrundaufgabe im Hive bis zu 100 fällige Alarme je Ziel und Durchlauf. Fehlgeschlagene Zustellungen werden nach 15, 30, 60, 120 und 240 Sekunden erneut versucht. Nach sechs Fehlversuchen bleibt der Status „Fehlgeschlagen“. Abgelaufene Push-Endpunkte mit HTTP 404 oder 410 werden entfernt. Nach einem Abbruch zwischen Versand und Quittung sind doppelte Nachrichten möglich.
- Bei Fehlern den Filter für fehlgeschlagene Zustellungen, Uhrzeit, Zertifikate, DNS, Leserechte und `docker compose logs --tail 50 hive` prüfen. Logs vor der Weitergabe bereinigen. Nach einer Korrektur erneut testen. Die Verfügbarkeit des Hive separat überwachen.
