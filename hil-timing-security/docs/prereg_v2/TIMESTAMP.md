# Horodatage du préenregistrement (campagne v2)

- `MANIFEST.sha256` (SHA-256 `0e1d7ce5c8182ebde3664ba48f16c16c07a412cd08403fe048b43b0d7bdae6b6`) a été horodaté avec OpenTimestamps (client v0.8.0) le **04/12/2026 à 22:10 UTC**, avant tout run de la campagne v2.
- Seul le hachage a été envoyé (a/b.pool.opentimestamps.org, a.pool.eternitywall.com, ots.btc.catallaxy.com).
- Preuve : `MANIFEST.sha256.ots`, **complétée le 06/12/2026** (`ots upgrade`) : ancrée dans les blocs Bitcoin **978804**, 978825, 978828 et 978834.
- Avant l'horodatage, un test de liaison de 20 s (bringup, 42/42) a été fait ; il ne fait pas partie de la campagne.
- Le premier run de la campagne a démarré le 04/12/2026 à 23:13:34 (heure locale, soit 22:13:34 UTC), 3 min 26 s après l'horodatage (voir `data/raw/campaign_v2/unattended.log`).

Vérification : `sha256sum -c MANIFEST.sha256` puis `ots verify MANIFEST.sha256.ots`.

**Ce que la preuve établit exactement :**
- Les quatre calendriers publics ont reçu le hachage le 04/12/2026 à 22:10 UTC, soit 3 min 26 s avant le premier run. C'est l'attestation de tiers indépendants.
- Le premier bloc Bitcoin d'ancrage (978804) date de **22:53:29 UTC**. Sans faire confiance aux calendriers, la blockchain seule prouve donc l'existence du plan avant 22:53 UTC, c'est-à-dire pendant la campagne (22:13–23:08 UTC), et pas avant le premier run.
- **Les prédictions elles-mêmes** (Control R/D ≤ 0,896 à 60 % et 0,996 à 70 %) sont imprimées dans le manuscrit soumis à IEEE ESL en octobre 2026 (IEEE-ESL-Oct-26-0839, section IV-C). Elles étaient donc fixées et connues d'un tiers bien avant la campagne V2.
