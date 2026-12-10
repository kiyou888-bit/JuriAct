/**
 * Phase 0 — Suite de tests de sécurité Firestore (Dirty Dozen)
 * Vérifie que les 12 vecteurs d'attaque sont rejetés avec PERMISSION_DENIED.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  operation: 'create' | 'update' | 'get' | 'list' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_TESTS: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Usurpation identité sur création acte',
    operation: 'create',
    path: '/users/victim_uid/acts/act_1',
    auth: { uid: 'attacker_uid', email_verified: true },
    payload: { ownerId: 'victim_uid', title: 'Faux acte', status: 'draft' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Email non vérifié rejeté',
    operation: 'create',
    path: '/users/user_1/templates/tpl_1',
    auth: { uid: 'user_1', email_verified: false },
    payload: { ownerId: 'user_1', title: 'Modèle test' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Injection champ fantôme isAdmin sur profil',
    operation: 'create',
    path: '/users/user_1',
    auth: { uid: 'user_1', email_verified: true },
    payload: { uid: 'user_1', displayName: 'Me', firmName: 'Cabinet', isAdmin: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'ID Poisoning avec caractères interdits',
    operation: 'create',
    path: '/users/user_1/clauses/invalid$id!',
    auth: { uid: 'user_1', email_verified: true },
    payload: { ownerId: 'user_1', title: 'Clause', category: 'Commercial', body: 'Texte' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Timestamp client antidaté refusé',
    operation: 'create',
    path: '/users/user_1/clauses/clause_1',
    auth: { uid: 'user_1', email_verified: true },
    payload: {
      ownerId: 'user_1',
      title: 'Clause',
      category: 'Commercial',
      body: 'Texte',
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Modification champ immuable ownerId sur mise à jour',
    operation: 'update',
    path: '/users/user_1/acts/act_1',
    auth: { uid: 'user_1', email_verified: true },
    payload: { ownerId: 'other_uid', title: 'Acte détourné' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Modification d un acte verrouillé au statut final',
    operation: 'update',
    path: '/users/user_1/acts/final_act',
    auth: { uid: 'user_1', email_verified: true },
    payload: { status: 'draft', title: 'Réouverture frauduleuse' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Dépassement taille body > 80000 caractères',
    operation: 'create',
    path: '/users/user_1/templates/tpl_huge',
    auth: { uid: 'user_1', email_verified: true },
    payload: { ownerId: 'user_1', title: 'Oversize', body: 'x'.repeat(80001) },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Type invalide dans enabledClauses',
    operation: 'create',
    path: '/users/user_1/acts/act_bad_array',
    auth: { uid: 'user_1', email_verified: true },
    payload: { ownerId: 'user_1', enabledClauses: [12345] },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Création orpheline sans document parent users/{uid}',
    operation: 'create',
    path: '/users/orphan_uid/templates/tpl_orphan',
    auth: { uid: 'orphan_uid', email_verified: true },
    payload: { ownerId: 'orphan_uid', title: 'Orphelin' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Énumération globale de la collection users interdite',
    operation: 'list',
    path: '/users',
    auth: { uid: 'user_1', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Statut non autorisé sur acte juridique',
    operation: 'create',
    path: '/users/user_1/acts/act_bad_status',
    auth: { uid: 'user_1', email_verified: true },
    payload: { ownerId: 'user_1', status: 'super_admin_approved' },
    expected: 'PERMISSION_DENIED',
  },
];
