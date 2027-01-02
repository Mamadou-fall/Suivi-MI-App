# Suivi MI

Application personnelle de suivi des manifestations d'intérêt (Soned Afrique) —
HTML/CSS/JS, sans serveur ni base de données : toutes les données restent dans
le navigateur (localStorage), sur ton appareil, exactement comme pointage.

## Mettre le site en ligne (GitHub Pages)

1. Crée un nouveau dépôt sur GitHub (ex. `ami-suivi`), public.
2. Mets-y tout le contenu de ce dossier (`index.html`, `style.css`, `script.js`,
   `logo.js`, `manifest.webmanifest`, `sw.js`, le dossier `icons/` et le dossier
   `vendor/`) — soit en les glissant-déposant sur github.com, soit avec git :
   ```
   git init
   git add .
   git commit -m "Suivi MI — première version"
   git branch -M main
   git remote add origin https://github.com/<ton-compte>/ami-suivi.git
   git push -u origin main
   ```
3. Dans le dépôt GitHub : **Settings → Pages → Source : Deploy from a branch**,
   choisis la branche `main` et le dossier `/ (root)`, puis **Save**.
4. Après une à deux minutes, le site est en ligne à l'adresse :
   `https://<ton-compte>.github.io/ami-suivi/`

Pour mettre à jour l'application plus tard, remplace les fichiers modifiés
dans le dépôt (ou refais un `git add . && git commit && git push`) — GitHub
Pages republie automatiquement.

## Première ouverture

À la première ouverture, l'application demande de **créer une phrase
d'accès** (à la place d'un code à 4 chiffres). C'est cette phrase qu'il
faudra retaper à chaque ouverture sur cet appareil.

## Ce qui est "intelligent" et ce qui ne l'est pas (honnêteté technique)

Comme convenu, l'application n'a pas de serveur — donc pas d'IA intégrée en
arrière-plan. Voici concrètement ce que chaque fonction fait :

- **Import de tableau Excel (Manifestations / Réunions)** : reconnaît les
  colonnes par leur **nom** (ex. une colonne "Date de dépôt", "Partenaire",
  "Département"...). Ça couvre la grande majorité des tableaux classiques,
  mais un tableau avec des intitulés très inhabituels ne sera pas reconnu
  automatiquement — dans ce cas, il suffit de renommer l'en-tête de colonne
  avant import, ou de saisir la ligne à la main.
- **Reconnaissance intelligente d'image** : l'application ne peut pas analyser
  une photo elle-même (pas de serveur). Le bouton copie une question toute
  prête dans le presse-papiers et ouvre Claude dans un nouvel onglet — il
  suffit d'y coller l'image et la question, puis de recopier le résultat dans
  la fiche manuellement.
- **Génération de documents** : à partir de modèles professionnels tout
  prêts (nouvelle offre, relance, réponse positive/négative, intérêt pour une
  offre vue, dépôt du dossier, compte rendu), remplis avec tes informations.
  Le texte d'un document de référence est lu automatiquement s'il est au
  format `.txt` ou `.docx` ; pour un `.pdf`, il faut copier-coller le texte
  utile dans la case prévue (lire un `.pdf` directement demanderait une
  bibliothèque beaucoup plus lourde, non retenue pour garder l'application
  simple).
- **Synchronisation entre appareils** : il n'y a pas de serveur, donc pas de
  synchronisation automatique/en temps réel entre ton téléphone et ton
  ordinateur. Dans Réglages, le bouton « Synchroniser » exporte toutes les
  données dans un seul fichier à transférer toi-même (mail, Drive, clé USB,
  Bluetooth...), puis à importer sur l'autre appareil en un clic.
  L'importation remplace entièrement les données de l'appareil qui importe.
- **Décharges professionnelles** : logo Soned Afrique en en-tête, deux
  modèles distincts (« Décharge de remise » / « Décharge de réception »),
  objet/partenaire/date du document, et une deuxième zone de signature
  optionnelle pour le directeur (à activer avec la case à cocher).
- **Génération de document pas à pas** : l'application pose maintenant les
  questions une par une (type, titre, partenaire, département, référence)
  plutôt qu'un seul grand formulaire.
- **Lire ce tableau** : dans Manifestations et Réunions, un bouton lit à voix
  haute l'ensemble des fiches du tableau, l'une après l'autre.
- **Vérifier un document (détecteur)** : comme pour la reconnaissance
  d'image, il n'y a pas de vraie analyse automatique sans serveur. Le bouton
  prépare une question et ouvre Claude — c'est un contrôle assisté, pas un
  détecteur automatique.
- **Export Excel en couleur** : les Manifestations s'exportent avec de vraies
  couleurs de cellule (vert = MI confirmée, orange = AMI à l'étude, gris =
  écartée), grâce à une bibliothèque Excel plus complète (ExcelJS).
- **Vocal** : le volume est au maximum et le texte n'est plus coupé au milieu
  des noms propres. La prononciation exacte des noms (ex. noms de famille
  sénégalais) dépend cependant de la voix fournie par le téléphone/navigateur
  — l'application choisit la meilleure voix française disponible, mais ne
  peut pas forcer une prononciation précise depuis le code.
- **Recherche / Le Soleil** : aucun identifiant ni mot de passe n'est stocké
  dans l'application (ce ne serait pas sécurisé en local). Le lien ouvre
  simplement le site, à toi de te connecter ensuite normalement avec ton
  abonnement.
- **Alertes/notifications** : fonctionnent tant que l'application est ouverte
  (ou en arrière-plan sur certains téléphones si elle a été "installée" via
  le bouton d'installation du navigateur). Sans serveur, il n'est pas possible
  de garantir une notification si le téléphone est éteint ou l'application
  jamais ouverte depuis plusieurs jours — en pratique, une vérification se
  fait à chaque ouverture.
- **Envoi par mail** : les boutons "Envoyer par mail" ouvrent ta messagerie
  habituelle avec le texte déjà prêt. Un fichier (Excel, PDF) ne peut pas être
  joint automatiquement par ce procédé — il faut l'exporter d'abord, puis le
  joindre toi-même dans le mail qui s'ouvre.

## Structure des fichiers

```
index.html             page principale (verrouillage + application)
style.css              thème vert/blanc + mode sombre, responsive
script.js               toute la logique (manifestations, réunions, documents...)
logo.js                 logo Soned Afrique encodé (réutilisé depuis pointage)
manifest.webmanifest     permet d'installer l'application comme une app
sw.js                   service worker (fonctionne hors-ligne une fois ouvert)
icons/                  icônes de l'application
vendor/                 bibliothèques Excel (xlsx, ExcelJS), PDF (jsPDF) et
                        lecture .docx (JSZip), en local — pas besoin
                        d'internet pour ces fonctions une fois le site
                        chargé une première fois
```

## Sauvegarde de tes données

Dans **Plus → Réglages → Sauvegarde**, le bouton "Exporter" télécharge un
fichier `.json` avec toutes tes manifestations, réunions et réglages — à
garder précieusement et à réimporter si tu changes d'appareil ou si tu vides
un jour les données du navigateur par erreur.
