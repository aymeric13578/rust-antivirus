# ADR-010 : Journalisation
Statut : accepté

`antivirus-application` émet des événements via la façade `tracing`.
Seules les applications (cli, desktop) installent un abonné et choisissent
la sortie (stderr) et le niveau (variable RUST_LOG, `info` par défaut).
On ne journalise jamais le contenu d'un fichier.
