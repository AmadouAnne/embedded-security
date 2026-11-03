# Vérification du brouillon CASCADE (28/10/2026)

Faite sur les données brutes (`traces/timing/*.csv`), le code du firmware (`firmware/pqm4`, branche `nucleo-f411re-sca`, commit `d2eceac`) et les sources des références. Copie du brouillon avant corrections : `paper_avant_verification_2026-10-28.md`.

| Point | Constat | Action |
|---|---|---|
| Décapsulation : tous les essais à 408 562 cycles, variance nulle dans les deux classes | Confirmé : 45 057 (classe 0) + 45 467 (classe 1) essais, une seule valeur | Aucune |
| N = 90 525 (5 occurrences) | **Faux** : 90 524 essais. Le fichier a 90 525 lignes, en-tête compris | Corrigé partout |
| Contrôle keypair : 5 000 essais, 1 083 valeurs, de 377 893 à 389 791 cycles | Confirmé | Aucune |
| Groupes « 378 300–379 200 » et « 389 000–389 800 » | Imprécis : 4 844 essais de 377 893 à 379 348 ; 156 essais de 388 892 à 389 791 ; médianes à 10 720 cycles d'écart | Bornes et effectifs exacts |
| « Un tour d'échantillonnage par rejet en plus » | Interprétation non mesurée | Présentée comme hypothèse plausible, non vérifiée |
| Harnais dudect : `cpsid i`/`cpsie i` autour de l'appel, CYCCNT avant et après, xorshift32 initialisé par `randombytes()`, classes entrelacées | Conforme au code (`common/dudect.c`, lignes 125–158) | Aucune |
| Vérification KyberSlash (§5.3) | Faite dans `clean/poly.c`, alors que l'implémentation mesurée est **`m4fspeed`**. Dans `m4fspeed/poly.c` et `polyvec.c`, les divisions par `KYBER_Q` ne sont que dans des commentaires ; `poly_tomsg` utilise `((2t+1665)·80635)>>28` | §5.3 et résumé réécrits sur le code réellement mesuré ; limite ajoutée (instructions à durée variable introduites par le compilateur : c'est la mesure qui les couvre) |
| « Les 9 combinaisons passent les tests de validation » | Journal présent dans `kyber-sca/README.md` (lignes 70–87) | Aucune |
| Références | 5 emplacements provisoires | Remplacées par des références vérifiées (auteurs, revue, pages, DOI) : Bernstein et al. TCHES 2025 ; Bhasin et al. TCHES 2021 ; FIPS 203 ; Kannwischer et al. 2019 (ePrint 2019/844) ; Ravi et al. TCHES 2020 ; Reparaz et al. DATE 2017 |
| Autocitation MPU/PMP | Prépublication pas encore publique (HAL en modération) et elle lèverait l'anonymat | Retirée de la version anonyme |

## Reste à faire avant soumission
- Anonymiser la version LaTeX : bloc auteur, nom du fork `AmadouAnne/pqm4` (§4), liens GitHub (§9), « this project's prior AES-128 CPA work » (§8).
- Risque d'anonymat déjà existant : le dépôt GitHub public `kyber-sca/` décrit le même résultat. Ne rien y pousser de nouveau avant la soumission.
- Optionnel, avec la carte : la campagne « un seul octet corrompu » (§7).
