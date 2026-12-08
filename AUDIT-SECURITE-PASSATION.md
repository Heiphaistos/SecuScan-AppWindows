# Passation — audit de sécurité du 2026-12-08

Branche : `security/audit-2026-12-08`. Créée par une session Claude à la demande de Momo.
Rapport complet et vue d'ensemble : projet Claude « GITHUB HEIPHAISTOS », docs `claude/audit-securite-github-2026-12-08.md` et `claude/passation-corrections-securite.md`.

**Rien n'a été compilé ni testé.** Les commits ne touchent que des lockfiles, des fichiers de config et de la doc. Avant de fusionner : build + tests.

## Fait sur cette branche

- base: main @ 0559420
- npm audit fix [package-lock.json] rc=0: found 0 vulnerabilities
- commit: fix(deps): npm audit fix (lockfile uniquement)
- cargo update [src-tauri/Cargo.lock] tentés=10 échecs=0 []
- commit: fix(deps): cargo update ciblé sur les crates vulnérables
- commit: chore: active Dependabot (mises à jour hebdomadaires groupées)
- commit: docs: ajoute SECURITY.md

## Vulnérabilités de dépendances (OSV)

- Avant : 2 critiques, 2 hautes, 9 moyennes, 20 basses
- Après : 0 critiques, 0 hautes, 1 moyennes, 3 basses
- Critiques/hautes restantes : aucune

## Reste à faire ici

- Rien de spécifique : compiler, tester, fusionner.
- Compiler et lancer les tests, puis ouvrir la PR vers la branche par défaut.
- Supprimer ce fichier avant la fusion.
