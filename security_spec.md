# Spécification de sécurité Firestore — JurisActe

## 1. Invariants de données
1. Un profil `/users/{userId}` ne peut être lu, créé, modifié ou supprimé que par son propriétaire authentifié (`request.auth.uid == userId` et `email_verified == true`). L'opération `list` sur `/users` est strictement interdite.
2. Tout modèle (`/users/{userId}/templates/{templateId}`), acte (`/users/{userId}/acts/{actId}`) ou clause (`/users/{userId}/clauses/{clauseId}`) ne peut être créé que si le document parent `/users/{userId}` existe (`Master Gate`) et si `ownerId == request.auth.uid == userId`.
3. Aucun champ fantôme (`shadow field`) ne peut être injecté grâce au contrôle strict `hasAll(...) && hasOnly(...)` dans les helpers `isValid*` et `affectedKeys().hasOnly(...)` lors des mises à jour.
4. Les horodatages `createdAt` et `updatedAt` sont obligatoirement égaux à `request.time` à la création ; `createdAt` et `ownerId`/`uid` sont immuables après création ; `updatedAt` doit être égal à `request.time` à chaque mise à jour.
5. Un acte juridique ayant atteint le statut terminal `'final'` est verrouillé : aucune mise à jour ultérieure n'est autorisée (l'utilisateur doit le dupliquer pour créer un nouveau brouillon).
6. Tous les identifiants de chemin (`userId`, `templateId`, `actId`, `clauseId`) sont validés par `isValidId()` (`^[a-zA-Z0-9_\-]+$`, longueur 1..128) et chaque chaîne/liste/map possède une borne de taille stricte.

## 2. Les 12 charges malveillantes (« Dirty Dozen »)
1. **Usurpation d'identité (Create)** : création d'un acte sous `/users/victim_uid/acts/a1` avec `ownerId: "victim_uid"` par l'attaquant `attacker_uid`.
2. **Email non vérifié** : écriture d'un modèle avec `request.auth.token.email_verified == false`.
3. **Injection de champ fantôme (Shadow Update)** : ajout d'un champ non autorisé `isAdmin: true` ou `isVerified: true` lors de la création ou mise à jour d'un profil ou d'un acte.
4. **Empoisonnement d'identifiant (ID Poisoning)** : utilisation d'un ID de document contenant des caractères spéciaux ou dépassant 128 caractères (`"../../admin"` ou 1500 caractères).
5. **Falsification temporelle** : envoi d'un `createdAt` ou `updatedAt` client antidaté au lieu de `ServerValue`/`request.time`.
6. **Modification d'un champ immuable** : tentative de modification de `createdAt` ou `ownerId` lors d'une mise à jour d'acte.
7. **Contournement de verrouillage terminal** : tentative de modification du contenu (`customContent` ou `status: "draft"`) d'un acte déjà au statut `'final'`.
8. **Dépassement de capacité (Denial of Wallet)** : envoi d'un `body` de modèle dépassant 80 000 caractères ou d'un tableau `fields` de plus de 40 éléments.
9. **Type invalide dans une liste (Array Guard)** : envoi de `enabledClauses: [12345]` (entier au lieu de chaîne) ou `fields: ["invalid"]`.
10. **Enregistrement orphelin (Master Gate)** : création d'un modèle sous `/users/{uid}/templates/t1` alors que le document parent `/users/{uid}` n'existe pas.
11. **Énumération globale (List Leak)** : tentative de `list` sur `/users` ou `list` sur `/users/other_uid/acts` sans correspondance de propriétaire.
12. **Catégorie ou statut invalide** : envoi de `status: "approved_by_admin"` ou `category: "ArbitraryCategory"`.
