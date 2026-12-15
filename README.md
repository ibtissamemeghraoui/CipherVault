# CipherVault 🔐

Coffre-fort chiffré pour Android (Kotlin, Jetpack Compose). Les algorithmes **AES, AES-CMAC, RSA-OAEP, RSA-PSS et le partage de secret de Shamir sont codés à la main**, puis comparés aux implémentations de Java et aux vecteurs de test officiels.

> ⚠️ **Projet pédagogique.** L'AES et le RSA maison ne sont pas protégés contre les attaques par mesure du temps. En production, on utilise les bibliothèques du système (voir [Limites connues](#limites-connues)).

![CI](https://github.com/ibtissamemeghraoui/CipherVault/actions/workflows/android.yml/badge.svg)

## Fonctions

| Fonction | Détail |
|---|---|
| Coffre de fichiers | Chiffrement hybride : AES-CBC (128, 192 ou 256 bits selon une rotation) + AES-CMAC, clé de fichier protégée par RSA-OAEP |
| Intégrité | Le tag CMAC est vérifié **avant** tout déchiffrement (chiffrer puis authentifier) |
| Partage signé | Fichier chiffré pour un seul destinataire (RSA-OAEP), signé par l'expéditeur (RSA-PSS), contacts reconnus par empreinte |
| Rotation des clés | Nouvelle paire RSA : les fichiers sont re-protégés sans être rechiffrés |
| Journal d'activité | Chaîne AES-CMAC : toute modification, suppression ou insertion est détectée |
| Clé privée protégée | Chiffrée par une clé AES-256 de l'Android Keystore, usage soumis à la biométrie |
| Parts de récupération | Partage de secret de Shamir : k parts sur n reconstruisent un secret |
| Coffre à double fond | Deux mots de passe, deux contenus indiscernables (PBKDF2 + AES-GCM de Java) |
| Verrouillage auto | À la sortie de l'application et après inactivité ; captures d'écran bloquées |

## Attaque → protection → preuve

| Attaque | Protection | Code | Preuve (test) |
|---|---|---|---|
| Fichier modifié (un seul bit) | Tag AES-CMAC vérifié avant déchiffrement | `Hybrid`, `Cmac` | `HybridTest.hybride_attaques_refusees`, `CryptoTest.hybridRoundTripAndTamper` |
| En-tête falsifié (taille de clé forcée à 128 bits, numéro de message) | En-tête inclus dans l'authentification | `Hybrid` | `HybridTest.hybride_attaques_refusees` |
| Rejeu d'un ancien paquet | Numéro de message minimal (`seqMin`) | `Hybrid` | `HybridTest.hybride_attaques_refusees` |
| Mauvaise clé privée | Échec du déchiffrement RSA-OAEP | `Rsa`, `Hybrid` | `HybridTest.hybride_attaques_refusees` |
| Partage modifié d'un bit, tronqué ou aléatoire | Signature RSA-PSS + vérification de format | `Sharing`, `RsaPss` | `SharingTest.toute_modification_d_un_bit_est_refusee`, `fichier_tronque_ou_quelconque_refuse` |
| Usurpation d'identité (Eve se fait passer pour Alice) | La signature est vérifiée avec la clé du contact connu par son empreinte | `Sharing`, `Fingerprint` | `SharingTest.partage_usurpe_par_eve_refuse`, `fausse_signature_refusee` |
| Fichier intercepté par un tiers | Chiffrement RSA-OAEP pour le seul destinataire | `Sharing`, `Rsa` | `SharingTest.mauvais_destinataire_refuse` |
| Expéditeur inconnu | Refus si l'empreinte n'est pas dans les contacts | `Sharing` | `SharingTest.expediteur_inconnu_refuse` |
| Clé publique faible importée (512 bits) | Taille minimale 2048 bits exigée | `Sharing` | `SharingTest.cle_publique_trop_faible_refusee` |
| Journal truqué (modification, date, suppression, réordonnancement, insertion) | Chaîne AES-CMAC ligne à ligne | `AuditChain` | `AuditChainTest` (7 scénarios) |
| Ancienne clé réutilisée après rotation | Enveloppes RSA refaites avec la nouvelle clé | `Rotation` | `RotationTest.la_rotation_garde_le_contenu_et_change_l_enveloppe` |
| Rotation lancée avec une mauvaise clé | Refus | `Rotation` | `RotationTest.rotation_avec_une_mauvaise_ancienne_cle_est_refusee` |
| Perte d'un secret / vol de quelques parts | Partage de Shamir k parmi n | `Shamir` | `ShamirTest` (8 tests, toutes les combinaisons de 3 parts sur 5) |
| Part recopiée avec une faute de frappe | Somme de contrôle dans l'encodage texte | `Share` | `ShamirTest.une_faute_de_frappe_est_detectee` |
| Vol de la clé privée sur le téléphone | Android Keystore (AES-256, non exportable) + biométrie | `KeyVault` | Démonstration sur appareil (non testable en test unitaire local) |
| Contrainte à révéler son mot de passe | Deux coffres indiscernables, un mot de passe chacun | `DualVault` | Démonstration sur appareil |

## Correction de la cryptographie maison

Chaque algorithme est comparé à une référence indépendante :

| Algorithme | Référence | Test |
|---|---|---|
| S-box AES | Calcul mathématique (inverse dans GF(2⁸) + transformation affine) | `AesTest.sbox_table_egale_au_calcul_mathematique` |
| AES-128/192/256 | Vecteurs FIPS-197 (annexes B et C) et `javax.crypto` | `AesTest`, `CryptoTest.aesMatchesJavax` |
| AES-CBC + PKCS#7 | `AES/CBC/PKCS5Padding` de Java, longueurs 0 à 1000 octets | `AesTest.cbc_identique_a_javax_crypto` |
| AES-CMAC | Vecteurs de la RFC 4493 | `CmacTest` |
| RSA-OAEP (SHA-256) | Interopérable dans les deux sens avec Java | `HybridTest`, `CryptoTest.oaepInteropWithJavax` |
| RSA-PSS (SHA-256) | Interopérable dans les deux sens avec Java | `RsaPssTest`, `CryptoTest.pssInteropWithJavax` |

Au total, 60 tests unitaires de cryptographie (61 avec le benchmark), exécutés sans émulateur.

## Performances

Mesurées avec `BenchmarkTest` sur PC (JVM), moyenne de plusieurs exécutions après échauffement. Sur un téléphone, les temps sont plus élevés.

| Opération | CipherVault | Java | Écart |
|---|---|---|---|
| AES-128-CBC chiffrement, 1 Mo | 49,38 ms | 5,03 ms | ×9,8 |
| AES-256-CBC chiffrement, 1 Mo | 81,25 ms | 4,05 ms | ×20,1 |
| AES-CMAC, 1 Mo (Java : HMAC-SHA256, algorithme différent) | 68,71 ms | 1,54 ms | ×44,7 |
| RSA-2048 génération de clés | 305,09 ms | 225,78 ms | ×1,4 |
| RSA-OAEP chiffrement (clé publique) | 0,27 ms | 0,28 ms | ×0,9 |
| RSA-OAEP déchiffrement (clé privée) | 3,45 ms | 3,29 ms | ×1,0 |
| RSA-PSS signature | 2,68 ms | 2,08 ms | ×1,3 |
| RSA-PSS vérification | 0,09 ms | 0,09 ms | ×1,1 |

**Comment lire ces chiffres**

- **AES : 10 à 20 fois plus lent que Java.** C'est attendu : la JVM utilise des instructions matérielles dédiées (AES-NI) et du code optimisé, alors que l'AES maison fonctionne octet par octet avec des tables. Ça reste suffisant pour un coffre de fichiers (environ 20 Mo/s en AES-128 sur PC).
- **AES-CMAC** : la comparaison avec HMAC-SHA256 n'est qu'un ordre de grandeur, ce sont deux algorithmes différents (Java n'a pas de CMAC standard).
- **RSA : presque identique à Java, et ce n'est pas un hasard.** Le calcul lourd (l'exponentiation modulaire) est délégué à `java.math.BigInteger`, comme dans l'implémentation de Java. Ce qui est codé à la main dans le RSA, c'est la génération de clés (Miller-Rabin), le CRT, le remplissage OAEP et PSS. Les performances ne mesurent donc pas une arithmétique de grands nombres écrite à la main.

## Architecture

```mermaid
flowchart TD
    UI["Interface Compose<br/>Coffre · Partage · Sécurité · Journal"] --> State[AppState]
    State --> Hybrid
    State --> Sharing
    State --> Rotation
    State --> Audit[AuditChain]
    State --> KV[KeyVault]
    Hybrid --> AES["Aes + Cbc"]
    Hybrid --> Cmac
    Hybrid --> RSA["Rsa (OAEP)"]
    Sharing --> RSA
    Sharing --> PSS[RsaPss]
    Rotation --> Hybrid
    Audit --> Cmac
    Cmac --> AES
    KV --> KS["Android Keystore<br/>+ biométrie"]
    UI --> Shamir
    UI --> DV["DualVault<br/>(PBKDF2 + AES-GCM Java)"]
```

Le code cryptographique est dans `app/src/main/java/com/ciphervault/app/crypto/`, les tests dans `app/src/test/java/com/ciphervault/app/crypto/`.

## Lancer le projet

1. Ouvrir le dossier dans **Android Studio**.
2. Attendre la synchronisation Gradle, puis ▶ **Run** sur un appareil ou un émulateur.
3. Tests : clic droit sur le dossier `crypto` des tests > *Run Tests*, ou en ligne de commande :

```bash
./gradlew testDebugUnitTest
```

## Limites connues

- **Attaques par mesure du temps** : l'AES est à tables (accès mémoire dépendant des données) et le RSA repose sur `BigInteger`. Aucune protection contre les canaux auxiliaires. En production : bibliothèques du système.
- **Pas d'audit externe** : la cryptographie n'a été validée que par les tests ci-dessus.
- **Journal** : couper la **fin** du journal n'est pas détectable sans ancrage du dernier tag (cas documenté dans `AuditChainTest.limite_connue_couper_la_fin_du_journal_ne_se_voit_pas`).
- **Double fond** : utilise PBKDF2 et AES-GCM de Java, pas l'AES maison. Il ne cache ni la présence de l'application ni la taille totale des données.
- **Shamir** : l'écran actuel découpe un secret saisi ; le lien direct avec la clé privée RSA n'est pas encore fait.
- **Réseau** : pas de transfert direct entre deux téléphones ; les partages sont échangés sous forme de fichiers.

## Pistes d'amélioration

Remplacer l'AES à tables par une version en temps constant, relier Shamir à la clé privée, transfert chiffré en TLS entre appareils, ancrage du dernier tag du journal.
