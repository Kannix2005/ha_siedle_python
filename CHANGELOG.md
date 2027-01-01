# Changelog

Alle wichtigen Änderungen an diesem Projekt werden hier dokumentiert.

Das Format basiert auf [Keep a Changelog](https://keepachangelog.com/de/1.0.0/),
und dieses Projekt folgt [Semantic Versioning](https://semver.org/lang/de/).

## [Unreleased]

### Geändert
- **Türkamera:** Ohne Türruf zeigt eine offene Ansicht ein neutrales Ruhebild statt „Wird verbunden". Nach dem Ruf bleibt das letzte Bild nicht mehr als „Live" stehen.

### Behoben
- Nach dem Ende eines Rufs fordert die Türkamera keine neuen Streams mehr an und schreibt das fehlende Bild nur einmal ins Log.

## [3.3.0b7] - 2027-01-01

Vorabversion zum Testen. Der Türruf ist an einer echten Anlage noch nicht zustande gekommen.

### Geändert
- **`siedle.call_door`:** Die Rufnachricht ist an die der Siedle-App angeglichen: kein Anzeigename (bisher mit Umlaut) sowie kein Port und kein Transport in Absender und Empfänger. Auf einer Anlage, auf der die App die Tür rufen kann, blieb der Ruf bisher nach `100 Trying` stehen (#18, Dank an @x-MaxG-x).
- Nach dem Annehmen gehen Bestätigung und Auflegen über die vom Server vorgegebene Route.
- Nimmt die Türstation einen Türruf an, zeigt die Türkamera Bilder wie beim Klingeln.

## [3.3.0b6] - 2027-01-01

Vorabversion zum Testen. Die Türkamera hat in #18 zum ersten Mal Bilder geliefert (Dank an @x-MaxG-x).

### Behoben
- **Eine Kameraansicht, die schon vor dem Klingeln offen war, blieb auf „Wird verbunden" stehen**, bis man sie neu öffnete. Sie wartet jetzt auf das Klingeln und wechselt dann von selbst auf Live.
- Bei jedem Klingeln wird ein neuer Stream angefordert. Ein Stream, der vorher ohne Ruf geöffnet wurde, liefert keine Bilder und wurde bisher weiterbenutzt.

### Bekannt
- Ohne Türruf liefert die Cloud kein Bild.

## [3.3.0b5] - 2026-12-30

Vorabversion zum Testen. Türkamera und Türruf sind an einer echten Anlage noch nicht erfolgreich erprobt. Beide Korrekturen beruhen auf dem Test von @x-MaxG-x in #18.

### Behoben
- **Türkamera:** Die Cloud antwortet nach dem Start des Streams zunächst mit 404. Die Integration gab dann sofort auf und pausierte 30 Sekunden. Sie fragt jetzt wie die Siedle-App weiter, bis das erste Bild da ist (höchstens 7 Sekunden). Ein einzelnes fehlendes Bild beendet den Stream nicht mehr.
- **`siedle.call_door`:** Der Ruf geht an dieselbe Adresse wie in der Siedle-App, mit Port und Transport. Bisher antwortete der Server nur mit `100 Trying`.
- Ein Türruf, den niemand annimmt, endet nach 60 Sekunden. Bisher blieb er offen und blockierte weitere Rufe.

## [3.3.0b4] - 2026-12-23

Vorabversion zum Testen. Türkamera und Türruf sind an einer echten Anlage noch nicht erprobt.

### Behoben
- **`siedle.call_door` beantwortet die Anmeldeaufforderung des Siedle-Servers (401/407)** (#29, Dank an @stebl27 für Analyse und Patches). Bisher endete der Türruf an dieser Stelle.

### Geändert
- Der Türruf bietet verschlüsseltes Audio und die von außen erreichbare Adresse an, wie bei der Annahme eines Klingelns. Schickt die Türstation schon vor dem Abheben Ton, wird er genutzt.

## [3.3.0b3] - 2026-12-23

Vorabversion zum Testen. Mit einer echten Türkamera ist sie noch nicht erprobt.

### Geändert
- Enthält alle Änderungen aus 3.2.7 und 3.2.8, darunter das Klingeln per FCM-Push und die Neuanmeldung. Benötigt Home Assistant 2025.3 oder neuer.

## [3.2.8] - 2026-12-23

### Behoben
- **Klingeln per FCM-Push wurde nie gemeldet.** Die Pushes kamen an, wurden aber wegen ihres Formats still verworfen, während der Status „verbunden" zeigte. Ohne SIP blieb das Klingeln dadurch ganz aus.
- Ein Klingeln, das per Push und per SIP ankommt, zählt einmal. Ist SIP verbunden, meldet es der SIP-Ruf; der Push springt ein, wenn binnen 5 Sekunden kein Ruf folgt.
- Pushes, die älter als 60 Sekunden sind, lösen kein Klingeln aus. Bereits empfangene werden bei Google bestätigt und nicht nach jedem Neustart erneut zugestellt.
- Beim Herunterfahren von Home Assistant werden SIP und FCM getrennt. Ein Klingeln in dieser Zeit führte zu Fehlern im Log und einem hängenden Ruf.

## [3.2.7] - 2026-12-23

### Hinzugefügt
- **Neuanmeldung ohne Löschen des Eintrags.** Lehnt Siedle die gespeicherten Zugangsdaten ab, bietet Home Assistant jetzt an, einen neuen QR-Code zu scannen. Entitäten und Optionen bleiben erhalten.

### Geändert
- **Benötigt Home Assistant 2025.3 oder neuer.** Ältere Versionen liefern ein `paho-mqtt`, mit dem sich die Integration nicht installieren lässt.
- **Bei mehreren Türstationen öffnet die Telefontaste die Tür, von der der Anruf kam**, bisher immer die erste. Lässt sich der Anruf keiner Tür zuordnen, wird keine geöffnet.
- Bei Aufnahme mit Weiterleitung endet nach der Aufnahmedauer nur noch die Aufnahme. Bisher wurde auch das Gespräch beendet.
- Nimmt niemand ab, beantwortet die Integration den Ruf bei Siedle mit 480, statt ihn offen zu lassen.

### Entfernt
- Die Option „Bitte-warten-Ansage". Sie hatte nie eine Wirkung: Die Tür wird erst verbunden, wenn jemand abhebt.

### Behoben
- **Ist das erste Weiterleitungsziel besetzt oder lehnt es ab, klingelt jetzt das nächste.** Bisher geschah das nur bei Zeitüberschreitung.
- **Die FRITZ!Box-Anwahl konnte nicht funktionieren**, weil sie Basic statt der verlangten Digest-Anmeldung benutzte. Das Passwort wurde dabei kaum geschützt übertragen.
- **Geleerte Optionen** wie Zielnummer oder SIP-Passwort sprangen auf den alten Wert zurück.
- Nach einem Neustart wurde das Token von der Einrichtung statt des zuletzt erneuerten benutzt, und gleichzeitige Anfragen erneuerten es mehrfach.
- Telefontasten: Gleiche Ziffern kurz hintereinander zählten nur einmal, mehrstellige Codes wirkten erst nach 3 Sekunden und gingen beim Auflegen verloren, und während des Türöffnens stockte der Ton.
- `siedle.call_door`: Auflegen während des Klingelns beendet den Ruf jetzt auch an der Tür. Mit Weiterleitung kam kein Ton von der Tür, und ein wiederholtes 200 OK ließ das Telefon doppelt klingeln.
- „Letzte Aufnahme" und Anruf-Historie kennen jetzt auch Aufnahmen weitergeleiteter Anrufe; `dtmf_door_opened` in der Historie wird gesetzt, wenn die Tür noch während des Gesprächs öffnet.
- Das Event `siedle_dtmf_action` wird nur noch ausgelöst, wenn die Aktion gelungen ist.
- Das Optionsmenü und die Wochentage erscheinen in der eingestellten Sprache.

## [3.3.0b2] - 2026-12-23

Vorabversion zum Testen. Mit einer echten Türkamera ist sie noch nicht erprobt.

### Sicherheit
- Enthält alle Korrekturen aus 3.2.6, darunter die Sicherheitslücke in der QR-Scanner-Seite. Wer 3.3.0b1 nutzt, sollte aktualisieren.

### Behoben
- Brach Home Assistant einen Bildabruf ab, bevor die Cloud den Stream gestartet hatte, blieb der Stream offen. Er wird jetzt auch dann nach 30 Sekunden beendet.
- Lässt sich kein neues Bild laden, liefert die Kamera ein altes nur noch 30 Sekunden lang. Bisher speicherte `camera.snapshot` ohne Fehler ein beliebig altes Bild, womöglich mit dem vorigen Besucher.

## [3.2.6] - 2026-12-23

### Sicherheit
- **Über einen präparierten Link auf die QR-Scanner-Seite ließ sich fremder Code ausführen.** Die Seite ist ohne Anmeldung erreichbar. Öffnete jemand mit angemeldetem Browser einen solchen Link auf die eigene Home-Assistant-Adresse, konnte der Code auf die Anmeldung zugreifen. Ein Update wird dringend empfohlen.
- SRTP-Schlüssel, die SIP-Anmeldeantwort und die Türöffner-Codes stehen nicht mehr im Log, ebenso wenig die signierten Daten beim Öffnen der Tür und bei fehlgeschlagenen Anfragen an Siedle.

### Geändert
- Das Event `siedle_call_state` enthält beim Klingeln kein Feld `sdp` mehr. Es enthielt den SRTP-Schlüssel des Gesprächs.

### Behoben
- **Neue Aufnahmen erschienen nicht in der Mediathek und ließen sich nicht abrufen.** Sie wurden neben dem Ordner `doorbell` gespeichert, gelesen wird aber aus ihm. Vorhandene Aufnahmen werden beim Update einmalig dorthin verschoben.
- **Der QR-Scanner funktionierte bei der ersten Einrichtung nicht**, weil Home Assistant die Scanner-Bibliothek erst nach der Einrichtung auslieferte (vermutlich die Ursache von #38).
- **War der Siedle-SIP-Server beim Start von Home Assistant nicht erreichbar, blieb SIP bis zum Neuladen aus.** Die Verbindung wird jetzt im Hintergrund weiter versucht.
- Klingelte es kurz hintereinander, konnte das verspätete Ende des ersten Rufs den zweiten beenden.
- Wurde die Integration während eines neuen Verbindungsaufbaus entladen, blieb die alte SIP-Verbindung aktiv, und Klingeln wurde danach doppelt gemeldet.

## [3.3.0b1] - 2026-12-05

Vorabversion zum Testen. Mit einer echten Türkamera ist sie noch nicht erprobt.

### Hinzugefügt
- **Experimentell: Bilder der Türkamera** (#18). Die Entität „Türstation Kamera" fordert bei der Siedle-Cloud einen Videostream an, sobald ein Bild abgerufen wird (Dashboard-Karte, `camera.snapshot`), und holt Einzelbilder, so wie es die Siedle-App macht. Nach 30 Sekunden ohne Abruf wird der Stream beendet. Hat kein Türkontakt eine Kamera, wird die Cloud nicht gefragt.
- Offen ist, ob die Cloud auch ohne aktiven Türruf ein Bild liefert und wie schnell die Bilder kommen. Rückmeldungen bitte in #18.

## [3.2.5] - 2026-12-02

### Behoben
- **Die manuelle Eingabe auf der QR-Scanner-Seite war nicht erreichbar, solange die Kamera nicht antwortete** (#38). Der Reiter „Manuell" erschien bei HTTPS erst, nachdem die Kamera gestartet oder der Start fehlgeschlagen war. Wartete der Browser auf die Kameraberechtigung, blieb die Seite bei „Kameraberechtigung wird angefordert…" stehen. Der Reiter ist jetzt von Anfang an da.
- Lässt sich die Scanner-Bibliothek nicht laden, wechselt die Seite zur manuellen Eingabe, statt ohne Meldung stehen zu bleiben.

## [3.2.4] - 2026-11-30

### Sicherheit
- **Türklingel-Aufnahmen waren ohne Anmeldung abrufbar.** Der Standard-Speicherpfad war `www/siedle_recordings`. Home Assistant liefert alles unter `www/` ohne Anmeldung unter `/local/` aus, und die Dateinamen (`doorbell_JJJJMMTT_HHMMSS.wav`) lassen sich erraten. Wer die Adresse der Home-Assistant-Instanz erreichte, konnte die Aufnahmen herunterladen. Der neue Standard ist `siedle_recordings` außerhalb von `www/`.
- **Beim Update werden vorhandene Aufnahmen einmalig verschoben**, von `www/siedle_recordings` nach `siedle_recordings`, wenn der Pfad noch auf dem alten Standard steht. Ein selbst gewählter Pfad bleibt unverändert. Liegt er unter `www/`, erscheint unter *Einstellungen → System → Reparaturen* ein Hinweis.

### Geändert
- **Links auf `/local/siedle_recordings/...` funktionieren nach dem Verschieben nicht mehr.** Wer solche Links in Dashboards oder Automationen nutzt, muss sie anpassen. Das Attribut `media_url` des Sensors „Letzte Aufnahme" zeigt für Pfade außerhalb von `www/` auf `/api/siedle/recordings/...`; diese Adresse verlangt eine Anmeldung.

### Behoben
- Die Mediathek spielt Aufnahmen jetzt aus jedem Speicherpfad ab. Bisher ging das nur für Pfade unter `www/`.

## [3.2.3] - 2026-11-22

### Behoben
- **Kein Ton vom Telefon und kein Auflegen bei einem SIP-Server im eigenen Netz** (#21, #36, Dank an @stebl27 und @hans-kn). Fügt der Server der Antwort keine `received=`-Adresse hinzu, weil kein NAT dazwischen liegt, ermittelte die Integration per STUN die öffentliche Adresse und trug sie für das Telefon ein. Die FRITZ!Box schickte den Ton und das `BYE` dann ins Internet. Für einen SIP-Server im privaten Netz wird jetzt kein STUN mehr gemacht; eine vom Server gemeldete `received=`-Adresse gilt weiterhin.
- Die Warnung „Could not determine external IP" erscheint bei einem SIP-Server im eigenen Netz nicht mehr.

## [3.2.2] - 2026-11-19

### Hinzugefügt
- **Schalter „Weiterleitung"**. Die Anrufweiterleitung lässt sich jetzt im laufenden Betrieb ein- und ausschalten, zum Beispiel per Automation nur bei Anwesenheit. Bisher ging das nur über die Optionen, und jede Optionsänderung lädt die Integration neu; ein Klingeln in dieser Zeit konnte verloren gehen. Der Schalter merkt sich seinen Zustand über Neustarts. Ohne Zielrufnummer ist er nicht verfügbar.

### Geändert
- **Die Option „Anrufweiterleitung aktivieren" entfällt**, der Schalter ersetzt sie. Beim Update übernimmt der Schalter den bisherigen Wert der Option. Bei neuen Installationen ist die Weiterleitung an, sobald eine Zielrufnummer eingetragen ist.
- **Die „Erlaubte Anrufernummer" gilt jetzt unabhängig davon, ob die Weiterleitung an ist.** Bisher wurde der Filter für Anrufe vom externen SIP-Server zur Tür bei ausgeschalteter Weiterleitung nicht angewendet.

## [3.2.1] - 2026-11-19

### Behoben
- **Nicht erreichbare STUN-Server verzögerten das Weiterleiten um bis zu 16 Sekunden.** Die vier STUN-Server wurden nacheinander mit je 2 Sekunden Wartezeit abgefragt, einmal pro RTP-Socket. In dieser Zeit klingelte das Telefon noch nicht, und `siedle.hangup_call` musste warten. Jetzt werden alle Server gleichzeitig gefragt, die erste Antwort zählt, und die Abfrage endet samt Namensauflösung nach höchstens 1,5 Sekunden.

## [3.2.0] - 2026-11-18

### Hinzugefügt
- **Lautstärke pro Richtung** (#35). Unter *Konfigurieren → Anrufweiterleitung* gibt es zwei neue Optionen „Lautstärke Tür → Telefon" und „Lautstärke Telefon → Tür" in dB (−12 bis +18, Standard 0 = unverändert). Laute Stellen werden weich begrenzt statt abgeschnitten. DTMF-Töne bleiben unverändert.

### Geändert
- **`siedle.call_door` meldet einen klaren Fehler, wenn Siedle den Türruf für die Anlage nicht freigibt** (#29). Bei 6+n-Anlagen (Gerätetyp ME6N) nimmt der Siedle-Server den Ruf nur mit `100 Trying` an und stellt ihn nie durch; die Siedle-App bietet den Türruf dort gar nicht an. Der Diagnose-Download zeigt die Freigabe als `door_direct_call`.

### Behoben
- **Wettläufe zwischen den Threads der Anrufsteuerung** (#30). Anrufzustand und RTP-Bridge wurden von beiden SIP-Verbindungen, Timern und Home-Assistant-Diensten ohne Sperre geändert. Kam zum Beispiel das Abheben am Telefon gleichzeitig mit dem Abbruch der Türstation, konnten RTP-Threads verwaist weiterlaufen. Die Anrufsteuerung läuft jetzt unter einer gemeinsamen Sperre.
- **SIP-Nachrichten konnten auf TLS/TCP nur teilweise gesendet werden** (#30). Geschrieben wird jetzt immer die ganze Nachricht, und Lesen und Schreiben auf derselben TLS-Verbindung überschneiden sich nicht mehr.
- **Die SRTP-Antwort übernimmt Tag und Verfahren des Angebots** (#28). Bisher wurde die erste `a=crypto`-Zeile des gesamten Angebots genommen, auch wenn sie zu einem Videostrom gehörte, und immer mit Tag 1 geantwortet.

## [3.1.9] - 2026-11-18

### Behoben
- **Auflegen während des Klingelns blockierte die Türstation etwa 45 Sekunden** (#25). `siedle.hangup_call` beendete einen noch klingelnden Türruf nur lokal; der Siedle-Server hielt ihn offen, und weiteres Klingeln kam in dieser Zeit nicht an. Der Ruf wird jetzt kurz angenommen (ohne Ton) und sofort mit `BYE` beendet. Das beendet das Klingeln auch auf den anderen Geräten des Siedle-Kontos.
- **FRITZ!Box meldete alle 5 Minuten „Anmeldung … nicht erfolgreich"** (#26). Die Erneuerung der SIP-Registrierung benutzte die Nonce der vorigen Anmeldung, die die FRITZ!Box kein zweites Mal annimmt. Jede Erneuerung läuft jetzt wie die erste Anmeldung ab. Wird eine Erneuerung abgelehnt oder bleibt sie 32 Sekunden unbeantwortet, baut die Integration die Verbindung neu auf, statt weiter „verbunden" zu melden. Gewährt der Server eine kürzere Gültigkeit, wird entsprechend früher erneuert.
- **MQTT blieb bis zum Neuladen aus, wenn der erste Verbindungsaufbau scheiterte** (#31), zum Beispiel wenn Home Assistant vor dem Internetzugang startet. Die Verbindung wird jetzt im Hintergrund weiter versucht.
- **Ein abgelehnter Access-Token wurde nach einem `401` nicht erneuert** (#33). Türöffner, Licht und Statusabfrage scheiterten, bis der Token von selbst ablief.
- **Nach dem Entladen der Integration konnte ein FCM-Client weiterlaufen** (#33), wenn das Entladen in einen Verbindungsaufbau fiel. Folge waren doppelte Klingel-Ereignisse.
- **SIP-Anfragen wie `OPTIONS`, `UPDATE` und `NOTIFY` blieben unbeantwortet** (#33). Sie bekommen jetzt `200 OK`, unbekannte Anfragen `501`. Ein `INVITE` innerhalb eines laufenden Gesprächs wird beantwortet, statt als neues Klingeln das Gespräch zu beenden.
- Fehlerantworten auf SIP-Anfragen tragen jetzt wie vorgeschrieben einen To-Tag (RFC 3261 §8.2.6.2).

### Sicherheit
- **Der Diagnose-Download enthielt den DTMF-Türöffnercode und Anrufernummern im Klartext** (#32). Beide werden jetzt geschwärzt. Wer eine ältere Diagnose-Datei öffentlich geteilt hat, sollte den Türöffnercode ändern.

## [3.1.8] - 2026-11-17

### Sicherheit
- **Gefälschte RTP-Pakete konnten ein Gespräch stumm schalten.** Der SRTP-Rollover-Zähler wurde schon vor der Prüfung des Auth-Tags fortgeschrieben. Ein Angreifer, der Pakete an den RTP-Port schicken kann, konnte den Zähler verstellen; danach scheiterten alle echten Pakete an der Authentifizierung. Der Zähler wird jetzt nach RFC 3711 Anhang A geschätzt und erst nach bestandener Prüfung gespeichert. Das behebt auch verspätete Pakete rund um den Sequenzüberlauf (#24).
- **SIP über TLS/TCP: Übergroße Nachrichten beenden die Verbindung.** Eine Nachricht mit sehr großem `Content-Length` ließ den Empfangspuffer über die Obergrenze von 64 KiB hinaus wachsen. Die Verbindung wird in dem Fall jetzt getrennt und neu aufgebaut, statt im Datenstrom weiterzulesen; sonst könnte der Inhalt der Nachricht als eigene SIP-Nachricht gedeutet werden.

## [3.1.7] - 2026-11-17

### Behoben
- **Weitergeleitete Gespräche hatten nur Rauschen statt Ton** (#24). Die SRTP-Umsetzung wich von RFC 3711 ab: Initialisierungsvektor, Länge des Authentifizierungsschlüssels und der Rollover-Zähler im Auth-Tag stimmten nicht. Ver- und Entschlüsselung sind neu umgesetzt und gegen die Referenzwerte aus dem RFC und ein libsrtp-Paket getestet; das Auth-Tag wird jetzt tatsächlich verifiziert.
- **SIP über TLS/TCP verlor Nachrichten** (#27). Nachrichten wurden nicht nach `Content-Length` getrennt. Kam das SDP einer Antwort oder ein `BYE` in einem eigenen Segment, ging es verloren: kein Ton, und das Auflegen am Telefon kam nicht an.
- **Auflegen beendete das Gespräch an der Türstation nicht.** Das `BYE` zur Türstation hatte vertauschte Dialogparteien und kein Route-Set; der Siedle-Server schloss daraufhin die Verbindung. Es wird jetzt als Anfrage des Angerufenen aufgebaut (RFC 3261 §12.2.1.1).
- **Hinter einem SIP-Server in einem anderen Subnetz** (z. B. FRITZ!Box hinter einer Firewall) standen im SDP und im Kontakt die lokale Adresse. Ton und `BYE` des Telefons erreichten Home Assistant nicht. Es wird die Adresse eingetragen, unter der der Server Home Assistant sieht.
- **Unverschlüsselte Stille-Pakete liefen parallel zum Gespräch** (#28). Der Keepalive wird jetzt verschlüsselt und pausiert, sobald ein Telefon verbunden ist.
- **Aufnahmen waren verzerrt** (#34). Die Umrechnung von A-law und μ-law in PCM benutzte die Tabellen mit falschem Index.
- Der Sensor „Anrufstatus" zeigte beim Klingeln einen unübersetzten Zustand; `ringing_in` und `ringing_out` erscheinen jetzt als „Klingelt".
- Das Feld `button` im Klingel-Event war bei unbekannter Taste leer statt `default`.

### Geändert
- **Auf jedes Klingeln antwortet die Integration sofort mit `180 Ringing`**, wie die Siedle-App.
- **Der QR-Scanner lädt sein Skript nicht mehr von unpkg.com**, sondern aus der Integration (html5-qrcode 2.3.8, Apache-2.0).
- `paho-mqtt` steht wieder in den Requirements, damit MQTT nicht von einer zufällig vorhandenen Installation abhängt.
- Debug-Log: Spitzenpegel je Richtung alle 2 Sekunden, um Stille, Sprache und fehlerhafte Entschlüsselung zu unterscheiden. Der Anfang des SRTP-Schlüssels wird nicht mehr protokolliert.
- README: Abschnitt zur „Static Port"-Regel für OPNsense/pfSense und zwei neue Einträge unter „Häufige Probleme".
- Unit-Tests liegen jetzt im Repository und laufen in der CI.

## [3.1.6] - 2026-11-12

### Behoben
- **Nach einer längeren Unterbrechung blieb die Türklingel bis zum Neustart von Home Assistant stumm.** Scheiterten drei Reconnect-Versuche (Router-Neustart, Internetausfall), hielt der Health-Monitor die zuletzt angelegte, nie registrierte Verbindung für gesund und versuchte es nicht wieder. Eine gescheiterte Verbindung bleibt jetzt als verloren markiert, sodass weiter versucht wird. Dasselbe gilt für einen externen SIP-Server, der beim Start nicht erreichbar war — bisher blieb die Weiterleitung dann dauerhaft aus.
- **„Tür öffnen" meldete Erfolg, obwohl der Siedle-Server ablehnte.** Antwortete die API mit einem Fehler wie `403` oder `500`, wurde das nur protokolliert; Button, Dienst und DTMF-Türöffner galten als erfolgreich. Solche Fehler werden jetzt weitergereicht, und die Buttons zeigen sie in der Oberfläche an.
- **Eine zweite Aufnahme wurde vorzeitig beendet.** Klingelte es innerhalb der eingestellten Aufnahmedauer erneut, stoppte der Timer der ersten Aufnahme die zweite und legte das neue Gespräch auf.
- **Anrufe vom externen SIP-Server zur Tür blieben unbeantwortet.** Diese Richtung ist nicht umgesetzt; ein solcher Anruf überschrieb aber ein laufendes weitergeleitetes Gespräch und ließ den Anrufstatus auf „klingelt" hängen. Er wird jetzt mit `603 Decline` abgelehnt, ohne den Zustand anzufassen.
- **Abgebrochenes Setup hinterließ laufende Verbindungen.** Ein Fehler beim MQTT-Verbindungsaufbau brach das Setup ab, nachdem SIP bereits lief; beim nächsten Versuch lief alles doppelt. MQTT-Fehler brechen das Setup nicht mehr ab, eine gescheiterte SIP-Anmeldung wird sauber geschlossen, und beim Entladen verhindert ein Fehler in einem Schritt nicht mehr die übrigen.
- Der Sensor „Letzte Aufnahme" übergab einen Zeitstempel ohne Zeitzone, den Home Assistant bei einem Zeitstempel-Sensor nicht annimmt.
- Zwei Anfragen an die Siedle-Server bei der Einrichtung hatten kein Zeitlimit und konnten endlos hängen.

### Sicherheit
- **Keine Geheimnisse mehr im Debug-Log**: Das entschlüsselte Shared Secret, die Antwort der Endpoint-Registrierung (mit Passwort), die OAuth-Antwort (mit Tokens) und die Signatur der Türöffner-Anfrage wurden auf Debug-Ebene ausgeschrieben — Debug-Logs landen regelmäßig in öffentlichen Issues.
- **Diagnose-Dumps schwärzen jetzt auch `setup_info` und `setup_data`** (daraus lässt sich das Shared Secret ableiten) sowie Benutzernamen und Rufnummern in den Optionen.
- Die alte eigenständige QR-Scanner-Seite `index.html` im Repository entfernt. Sie wurde seit 2.0 nicht mehr benutzt und übernahm die Callback-URL noch ungeprüft aus der Adresse.

### Geändert
- README (deutsch und englisch) an den Code angeglichen: Entitäten mit ihren tatsächlichen Namen, alle acht Optionsseiten mit Standardwerten und Grenzen, der Dienst `call_door`, die Felder der Ereignisse. „Absendernummer" ist in Wahrheit ein Filter für Anrufe vom externen SIP-Server und entsprechend beschrieben.
- Übersetzungen vervollständigt: Die englische Fassung hatte keine Texte für die Dienste, `call_door` fehlte überall.
- `requirements.txt` entspricht wieder dem Manifest.

## [3.1.5] - 2026-11-11

### Behoben
- **Rufweiterleitung an eine FRITZ!Box brach direkt nach der Anmeldung ab — das Telefon klingelte, aber es gab keinen Ton** (#23, vermutlich auch #21). Verlangt der SIP-Server für das INVITE eine Digest-Anmeldung (`401`/`407`), lief die Wiederholung an RFC 3261 vorbei:
  - Das ACK auf die `401` trug einen neuen Via-Branch statt den des INVITE. Der Server konnte es keiner Transaktion zuordnen; die FRITZ!Box antwortet darauf mit `481 Call Leg/Transaction Does Not Exist`.
  - Antworten wurden keiner Anfrage zugeordnet. Jede Antwort ab `400` galt als Ablehnung des laufenden Anrufs — auch diese `481`, die Antwort auf ein CANCEL oder die Wiederholung einer längst erledigten Absage. Der Anruf wurde abgebaut, während die Gegenstelle ihn gerade aufbaute. Jetzt wirken nur noch Antworten auf das aktuell offene INVITE (Call-ID und CSeq-Nummer müssen passen).
  - Das INVITE mit Zugangsdaten begann einen neuen Dialog (neuer From-Tag, wieder `CSeq: 1`). Es behält jetzt Call-ID und From-Tag und zählt die CSeq hoch. Scheitert auch der Versuch mit Zugangsdaten, wird abgebrochen statt endlos wiederholt.
  - Die SDP der Wiederholung nannte immer die lokale Adresse, auch wenn für einen externen SIP-Server per STUN eine öffentliche ermittelt worden war.
- **Abgebrochene Weiterleitungen klingelten am Telefon weiter.** Das CANCEL passte nicht zum INVITE (anderer Via-Branch, Server- statt eigener Port im Via, From ohne Tag, feste `CSeq: 1`) und wurde vom Server deshalb nicht dem Anruf zugeordnet. Es wird jetzt aus den Daten des offenen INVITE gebaut.
- **Absagen wurden nie bestätigt.** Auf `486 Busy Here`, `487 Request Terminated` usw. folgte kein ACK; über UDP wiederholt der Server die Antwort dann rund 30 Sekunden lang, und jede Wiederholung wurde erneut als Absage verarbeitet — notfalls mitten im nächsten Klingeln. Endantworten werden jetzt immer per ACK abgeschlossen und Wiederholungen nicht mehr ausgewertet.
- **Ein nach dem Abbruch noch angenommener Anruf blieb als stumme Verbindung stehen.** Kommt das `200 OK` erst, nachdem die Integration den Anruf aufgegeben hat, wird es jetzt bestätigt und die Verbindung sofort mit BYE beendet. Ein wiederholtes `200 OK` für ein laufendes Gespräch wird nur noch erneut bestätigt, statt die Audiobrücke ein zweites Mal aufzubauen.
- Läuft die Weiterleitung in den Timeout und die Integration nimmt den Anruf selbst an (Auto-Answer), bricht sie das Klingeln am Telefon jetzt per CANCEL ab. Bisher klingelte es weiter, und ein spätes Abheben wurde in das bereits angenommene Gespräch gebrückt.
- Das BYE eines weitergeleiteten Anrufs trug dieselbe CSeq-Nummer wie das INVITE statt der nächsten.

### Hinzugefügt
- **DTMF-Türöffner über SIP INFO** (#23): Die FRITZ!Box meldet Tastendrücke als `INFO`-Anfrage. Diese wurden weder beantwortet noch ausgewertet. `application/dtmf-relay` und `application/dtmf` landen jetzt in derselben Erkennung wie die Töne aus dem RTP-Strom (RFC 4733); meldet der Server eine Taste auf beiden Wegen, zählt sie einmal.

### Hinweis
- 3.1.4 wurde nie als Release veröffentlicht; die Änderung von dort ist in 3.1.5 enthalten.

## [3.1.4] - 2026-10-05

### Geändert
- `requests`, `cryptography` und `aiohttp` stehen nicht mehr in den Requirements des Manifests. Home Assistant bringt alle drei selbst mit, und Hassfest lehnt solche Einträge inzwischen ab. Außerdem kann HA damit beim Laden der Integration keine abweichende `cryptography`-Version mehr nachinstallieren, die die Krypto-Bibliotheken im Core-Container aus dem Tritt bringt.

## [3.1.3] - 2026-10-04

### Behoben
- **Home Assistant stürzte nach einigen FCM-Reconnects mit `SIGSEGV` ab** (#22). Ursache ist der Socket-Handler von `fcm-receiver` 0.1.1: Alle Verbindungen teilen sich ein Stop-Event, das bei jedem Start zurückgesetzt wird, sodass Heartbeat- und Watchdog-Threads alter Verbindungen nie enden. Vor allem liest sein Reader `self.sock` in jeder Runde neu — nach einem Reconnect übernimmt der alte Reader den neuen Socket, und zwei Threads rufen `SSL_read` auf demselben SSL-Objekt auf. Das zerstört nativen Speicher. Ein Reconnect, der beim Stoppen noch wählte, lief außerdem trotzdem zu Ende und hinterließ eine Zombie-Verbindung. Die Integration ersetzt diesen Teil jetzt durch einen eigenen Transport (`fcm_transport.py`): genau ein Thread pro Verbindung, der als einziger auf seinen Socket zugreift und ihn auch selbst schließt; Ereignisse überholter Verbindungen werden verworfen, und nach dem Stoppen wird nicht mehr neu verbunden.
- Das Stoppen des FCM-Handlers wartet auf die Threads nicht mehr im Event-Loop, sondern im Executor.

### Geändert
- `fcm-receiver` ist auf `==0.1.1` festgelegt, weil der neue Transport auf dessen Interna aufsetzt.

## [3.1.2] - 2026-08-05

### Behoben
- **`Error parsing SIP message: invalid literal for int()`**: Der Parser hielt jede Zeile, die mit `SIP/2.0` beginnt, für eine Statuszeile — auch einen Via-Header (`SIP/2.0/UDP host:port;rport=…`). Der Versuch, daraus einen Statuscode zu lesen, warf eine Ausnahme, und die Nachricht wurde als ERROR verworfen. Erkannt wird jetzt nur noch eine echte Statuszeile (`SIP/2.0 <dreistelliger Code> [Grund]`); Bruchstücke werden auf Debug-Ebene protokolliert statt als Fehler.
- **Bruchstücke wurden als Anfragen fehlgedeutet**: Beginnt ein Bruchstück mit einer Header-Zeile, übernahm der Parser deren erstes Wort als SIP-Methode (`Content-Length:` als Methode). Die Nachricht wurde damit an die Rückrufe weitergereicht und traf dort als vermeintliche Antwort ohne Statuscode auf einen Vergleich mit `>= 400` — Ergebnis: `'>=' not supported between instances of 'NoneType' and 'int'`. Eine Anfragezeile muss jetzt der Form aus RFC 3261 entsprechen (`Methode SP URI SP SIP/2.0`); alles andere wird verworfen, bevor es weitergereicht wird. Die beiden Statuscode-Vergleiche sind zusätzlich gegen `None` abgesichert.

### Bekannt
- Die eigentliche Quelle solcher Bruchstücke ist die fehlende Nachrichtenrahmung auf TCP-Verbindungen: `recv()` liefert dort keine Nachrichtengrenzen, sodass ein Lesevorgang mitten in einer Nachricht beginnen oder zwei Nachrichten zusammenfassen kann. Das betrifft nur den externen SIP-Anschluss mit `transport: tcp` und tritt selten auf (zweimal an einem Tag). Eine saubere Rahmung über `Content-Length` steht aus.

## [3.1.1] - 2026-08-04

### Behoben
- **Der FCM-Watchdog riss gesunde Verbindungen ab.** Er wertete 30 Minuten ohne FCM-Verkehr als Fehler — bei einer Türklingel ist genau das der Normalzustand. In der Praxis verband er sich dadurch mehrmals pro Nacht grundlos neu (im Log: „no FCM traffic for 1800s — reconnecting"). Maßgeblich ist jetzt der Verbindungsstatus der Bibliothek; Funkstille löst erst nach 24 Stunden eine Selbstheilung aus, für den Fall eines hängenden Listeners, der sich weiterhin als verbunden meldet.
- **Neuregistrierung des Push-Tokens scheiterte mit `401 invalid_token`.** Der FCM-Handler benutzte den Zugriffstoken, den er beim Setup bekommen hatte; Siedle rotiert ihn aber. Bei jedem Reconnect schlug die Registrierung deshalb fehl und hinterließ „doorbell detection may not work". Der Token wird jetzt zum Aufrufzeitpunkt frisch aus der API gelesen.

## [3.1.0] - 2026-07-27

### Sicherheit
- **XSS in der QR-Scanner-Seite behoben**: Der Endpunkt `/api/siedle/qr_scanner` wird ohne Authentifizierung ausgeliefert und schrieb Query-Parameter ungeprüft in eingebettetes JavaScript. Ein präparierter Link konnte damit Skript im Origin von Home Assistant ausführen — also Session bzw. Token stehlen und darüber auch die Haustür öffnen. Werte werden jetzt escaped eingesetzt, und die Callback-URL wird immer aus dem Request abgeleitet statt aus einem Parameter übernommen.
- **SRTP prüft die Integrität**: Der empfangene HMAC wurde nie verifiziert („For now, skip verification"), und die RTP-Weiterleitung nahm Pakete beliebiger Absender an. Wer den Medien-Port erreichte, konnte ohne Schlüssel Audio in ein laufendes Türgespräch einspielen. Auth-Tags werden jetzt geprüft — scharf ab dem ersten gültigen Tag, damit eine abweichende Gegenstelle nicht stillschweigend die Audioverbindung verliert — und Pakete fremder Absender verworfen.
- **Kein Keystream-Reuse mehr**: Der AES-CTR-IV nutzte nur die 16-Bit-Sequenznummer und wiederholte sich nach etwa 21 Gesprächsminuten. Ein Rollover-Zähler fließt jetzt ein; in der ersten Rollover-Periode bleibt der IV unverändert, damit Gegenstellen kompatibel bleiben.
- Legacy-FCM-Zugangsdaten werden mit `0600` statt mit der Standard-Umask geschrieben, und Diagnose-Dumps schwärzen die Rufnummern der Weiterleitung.

### Behoben
- **Ein Klingeln löste bis zu zehn Anrufe aus** (#17): Wiederholte INVITEs — SIP sendet sie über UDP mehrfach, Proxys forken zusätzlich — galten jeweils als neues Klingeln, und ein bereits klingelnder weitergeleiteter Anruf wurde nie abgebrochen, sondern nur protokolliert. INVITEs werden jetzt über die Call-ID dedupliziert, und noch nicht angenommene Anrufe erhalten ein CANCEL.
- **FCM stirbt nicht mehr still** (#12): Der Listener-Thread konnte enden oder hängen bleiben, während der Status weiter „connected" meldete — Abhilfe war bisher nur, FCM manuell aus- und wieder einzuschalten. Ein Watchdog verbindet jetzt automatisch neu (mit Backoff), und `is_connected` meldet keine Verbindung mehr, deren Listener-Thread nicht läuft.
- **Token-Refresh überlastet die Siedle-API nicht mehr** (#11): Coordinator und Tastendrücke teilen sich eine Instanz und konnten den OAuth-Client gleichzeitig neu aufbauen. Der Refresh ist jetzt serialisiert und rate-limitiert; ein endgültig abgelehnter Grant wird gemerkt statt endlos wiederholt, und Home Assistant fragt über `ConfigEntryAuthFailed` nach einer neuen Anmeldung.
- **Dienste wirken auf die richtige Anlage**: `open_door` und `toggle_light` waren global registriert und zeigten auf die zuletzt geladene Konfiguration — bei zwei Türstationen öffnete sich damit unbemerkt die falsche Tür. Dienste lösen die passende Instanz jetzt über die Kontakt-ID auf, melden Fehler als `HomeAssistantError` statt als rohen Traceback und werden beim Entladen wieder abgemeldet.
- FCM-Registrierung wiederholt einen transienten `PHONE_REGISTRATION_ERROR` (danke an @arnoudkooi, #16) — ohne diesen Retry blieb FCM dauerhaft deaktiviert.

### Hinzugefügt
- **`call_door`-Dienst** (#18): startet ein Gespräch zur Türstation, ohne dass vorher geklingelt wurde. Der Dienst war seit dem ersten Commit als Platzhalter angelegt, aber nie implementiert. **Experimentell und nur Audio** — einen Video-Pfad hat die Integration bisher nicht.

- Updated integration icons

## [3.0.0] - 2025-07-07

### Hinzugefügt
- **F1: Anruf-Timeout mit Fallback** — Konfigurierbarer Timeout pro Weiterleitungsziel (Standard: 30s). Bei Timeout wird das nächste Ziel probiert.
- **F2: Mehrere Weiterleitungsziele** — Kommaseparierte Nummern (z.B. `**620,**621,**9`), werden sequentiell durchprobiert.
- **F4: Anruf-Historie Sensor** — `sensor.siedle_anrufhistorie` speichert die letzten 50 Anrufe mit Zeitstempel, Anrufer-ID, Dauer, Aufnahmedatei und DTMF-Aktionen.
- **F6: Zeitgesteuerte Weiterleitung** — Weiterleitung nur zu bestimmten Uhrzeiten und Wochentagen aktiv. Unterstützt Mitternachtsübergang (z.B. 22:00-06:00).
- **F7: Bitte-Warten-Ansage** — Spielt eine WAV-Datei oder einen Signalton für den Besucher an der Türstation ab, während der Anruf weitergeleitet wird.
- **F8: DTMF Türöffner** — Tür öffnen (z.B. `#`) oder Licht schalten (z.B. `*`) per Telefon-Tastendruck während eines aktiven Gesprächs. RFC 4733 Parsing.
- **F9: Media Source** — Türgespräch-Aufnahmen direkt im HA Media Browser abspielen und durchsuchen.
- **F10: Diagnostics Plattform** — Vollständiger Systemstatus (SIP, MQTT, FCM, RTP, Config) für Fehlersuche über Einstellungen → Diagnose.
- **F12: Mehrere Klingeltaster** — Unterscheidung verschiedener Klingelknöpfe per SIP Header Pattern-Matching.
- **F13: Fritz!Box Click-to-Dial** — DECT-Telefone an einer Fritz!Box per TR-064 Protokoll klingeln lassen (z.B. `**9` = alle Telefone, `**610` = DECT 1).
- **F14: Kamera-Entity Stub** — Vorbereitung für zukünftige Türkamera-Integration.
- **Neue Config-Flow Seiten**: Zeitplan, DTMF, Ansage, Fritz!Box (8 Menüpunkte total)
- **Neue Entitäten**: `sensor.siedle_anrufhistorie`, `camera.siedle_turstation_kamera`
- **DTMF Event** — `siedle_dtmf_action` Event wird gefeuert wenn DTMF-Aktion ausgeführt wird

### Geändert
- Config Flow erweitert um 4 neue Options-Seiten
- SIP Manager unterstützt nun sequentielle Weiterleitungsziele und Timeout
- RTP Handler erweitert um DTMF-Erkennung (DtmfDetector) und Audio-Wiedergabe (AudioPlayer)
- `manifest.json` Version auf 3.0.0, `aiohttp` als Dependency hinzugefügt
- README mit allen neuen Features aktualisiert

## [2.1.0] - 2025-06-28

### Hinzugefügt
- **SIP-Weiterleitung funktioniert** — Türklingel wird zuverlässig an externe SIP-Telefone weitergeleitet
- **Bidirektionale Audio-Brücke** — Gegensprechen über externes SIP-Telefon (SRTP ↔ RTP)
- **B2BUA-Architektur** — Vollständige Back-to-Back User Agent Implementation für Anrufweiterleitung

### Behoben
- Call Cleanup: `_end_call()` sendet nun BYE für CONNECTED+RECORDING States und räumt STUN-Cache auf
- CANCEL-Behandlung: Korrekte 487 "Request Terminated" Antwort mit vollständigem Cleanup
- RTP-Bridge-Reuse: `setup()` ruft `stop()` auf, wenn Bridge noch läuft; SRTP-Kontexte werden zurückgesetzt
- Duplikat-Thread: Entfernte doppelte B→A Thread-Erstellung (Copy-Paste Bug)
- Active Call Guard: Neue INVITEs beenden korrekt den vorherigen Anruf bevor ein neuer gestartet wird
- CSeq-basierte Antwort-Filterung verhindert OPTIONS/REGISTER 401/407 Spam

## [2.0.0] - 2025-02-05

### Hinzugefügt
- **SIP-Klingelerkennung** - Zuverlässige Erkennung von Türklingeln via SIP INVITE
- **Externer SIP-Server** - Unterstützung für FritzBox, Asterisk und andere SIP-Server
- **Anrufweiterleitung** - Leite Türklingel automatisch an externe Telefone weiter
- **Audio-Brücke** - Bidirektionale Audioübertragung zwischen Siedle und externem Telefon
- **Automatische Aufnahme** - Zeichne Türgespräche als WAV-Datei auf
- **Auflegen-Button** - Beende aktive Anrufe direkt aus Home Assistant
- **Neue Sensoren**:
  - `sensor.siedle_anrufstatus` - Aktueller Anrufstatus
  - `sensor.siedle_sip_status` - SIP-Verbindungsstatus
  - `sensor.siedle_letzte_aufnahme` - Pfad zur letzten Aufnahme
- **Neue Buttons**:
  - `button.siedle_auflegen` - Anruf beenden
  - `button.siedle_turoeffner` - Tür öffnen
  - `button.siedle_turlicht` - Licht einschalten
- **Options Flow** mit 4 Kategorien:
  - Allgemeine Einstellungen
  - Externer SIP-Server
  - Anrufweiterleitung
  - Aufzeichnung
- **Service** `siedle.hangup_call` zum Beenden von Anrufen

### Geändert
- Klingelerkennung um SIP INVITE erweitert (zusätzlich zu FCM)
- Architektur überarbeitet für bessere Wartbarkeit
- Version auf 2.0.0 erhöht wegen Breaking Changes

## [1.1.0] - 2025-01-15

### Hinzugefügt
- MQTT-Verbindung für Statusupdates
- FCM Push-Benachrichtigungen für Klingelerkennung
- Binary Sensor für Klingelstatus
- Events `siedle_event` und `siedle_doorbell`

### Geändert
- Verbesserte Fehlerbehandlung bei API-Aufrufen
- Timeout-Konfiguration hinzugefügt

## [1.0.0] - 2025-01-01

### Hinzugefügt
- Initiale Release
- Türöffner (Lock Entity)
- Türlicht (Switch Entity)
- QR-Code Scanner für einfache Einrichtung
- HMAC-signierte API-Anfragen
- Config Flow für UI-basierte Einrichtung
