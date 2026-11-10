# ADR-013 : Format d'import des signatures
Statut : accepté

Une signature par ligne : `sha256 <64 hexa> <score 0-100> <nom>`.
Séparateurs : espaces/tabulations ; nom = reste de la ligne. Lignes vides et `#` ignorées.
Le fichier doit être en UTF-8 (une ligne invalide est rejetée, commentaires compris).
Une ligne invalide est rejetée (numéro + raison) ; les valides sont importées en une
transaction. Aucune ligne valide : la base n'est pas touchée.
Bornes : ligne <= 1024 octets (sinon rejet), fichier <= 64 Mio (sinon erreur fatale).
Noms avec caractère de contrôle rejetés ; le contenu brut d'une ligne n'est jamais
recopié dans un message (injection dans le terminal).
Doublons : la dernière ligne l'emporte (INSERT OR REPLACE) ; le compteur « importées »
compte les lignes écrites, pas les empreintes distinctes.
Limites : la liste est lue en mémoire (<= 64 Mio) ; lire un tube nommé peut bloquer ;
l'intégrité/authenticité de la liste n'est pas vérifiée (voir ADR-012).
