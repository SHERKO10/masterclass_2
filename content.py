from models import Block, Objective, Partner, Pass, Slot, db

SETTINGS = [
    ('hero_kicker', 'Tech Campus Club IPNET', 'Accroche au-dessus du titre', 'text', 'Page d’accueil'),
    ('hero_title', 'Masterclass', 'Titre (ligne 1)', 'text', 'Page d’accueil'),
    ('hero_ribbon', 'Cybersécurité', 'Titre (ligne sur ruban bleu)', 'text', 'Page d’accueil'),
    ('hero_theme', 'De l’attaque à la résilience', 'Thème officiel', 'text', 'Page d’accueil'),
    ('hero_subtitle', 'Comprendre, détecter et neutraliser les cybermenaces en conditions réelles.', 'Sous-titre', 'text', 'Page d’accueil'),
    ('event_start', '2026-12-19T08:00:00+00:00', 'Début de l’événement (ISO 8601, heure de Lomé = UTC)', 'datetime', 'Événement'),
    ('event_date', 'Samedi 19 décembre 2026', 'Date affichée', 'text', 'Événement'),
    ('event_hours', '08h00 – 15h30', 'Horaires affichés', 'text', 'Événement'),
    ('venue', 'Hôtel Mirambeau, Lomé, Togo', 'Lieu', 'text', 'Événement'),
    ('venue_map', 'https://www.google.com/maps/search/?api=1&query=H%C3%B4tel+Mirambeau+Lom%C3%A9', 'Lien Google Maps', 'url', 'Événement'),
    ('capacity', '180', 'Nombre total de places (tous pass confondus)', 'number', 'Événement'),
    ('max_quantity', '50', 'Quantité maximale par réservation', 'number', 'Événement'),
    ('registration_open', '1', 'Inscriptions ouvertes (1 = oui, 0 = non)', 'number', 'Événement'),
    ('registration_deadline', '2026-12-17T18:00:00+00:00', 'Clôture des inscriptions (ISO 8601)', 'datetime', 'Événement'),
    ('early_bird_deadline', '2026-12-01T23:59:59+00:00', 'Fin du tarif Early Bird étudiant (ISO 8601)', 'datetime', 'Événement'),
    ('about_context', 'En Afrique de l’Ouest, les incidents de cybersécurité se multiplient dans les entreprises et les administrations, souvent faute de ressources humaines formées et de sensibilisation des dirigeants.\n\nLa Tech Campus Club IPNET organise, en clôture de l’année 2026, une masterclass de cybersécurité offensive et défensive à Lomé. Elle s’inscrit dans la continuité du TCC Hack & Defend 2026 et répond à un besoin concret : donner aux étudiants, aux professionnels IT et aux décideurs du secteur privé comme public une compréhension pratique des menaces que rencontrent les entreprises africaines, et des moyens de s’en protéger.\n\nL’attaque et la défense y sont démontrées en direct, sur une infrastructure simulée, pour rendre le savoir technique accessible et immédiatement utile.', 'Page À propos : contexte', 'textarea', 'Textes'),
    ('about_club', 'La Tech Campus Club IPNET est une structure estudiantine du IPNET Institute of Technology. Elle œuvre à la vulgarisation de la cybersécurité et de l’informatique à Lomé, au service du public togolais : ateliers, compétitions, rencontres avec des professionnels et masterclasses.', 'Page À propos : présentation du club', 'textarea', 'Textes'),
    ('scenario_text', 'Toute la journée s’appuie sur une entreprise fictive et son environnement informatique : réseau, systèmes, utilisateurs et ressources critiques. La Red Team attaque cette infrastructure en direct, puis la Blue Team détecte, analyse et remédie. Chaque étape est expliquée au public.', 'Page Programme : scénario', 'textarea', 'Textes'),
    ('kit_text', 'Chaque participant repart avec le kit PDF envoyé le soir même (panorama des menaces, checklist des 10 mesures, playbook des outils utilisés), une attestation nominative numérotée vérifiable par QR code et l’accès au groupe WhatsApp des participants. À partir du Pass Exploit : 7 jours d’accès au lab en ligne après l’événement.', 'Page Programme : kit et attestations', 'textarea', 'Textes'),
    ('sponsor_text', 'Vous voulez soutenir la formation des futurs talents cyber au Togo ? Écrivez-nous et nous vous envoyons le dossier de partenariat.', 'Page Partenaires : appel à partenaires', 'textarea', 'Textes'),
    ('footer_text', 'Masterclass cybersécurité, Lomé, 19 décembre 2026.', 'Pied de page', 'text', 'Textes'),
    ('contact_email', 'ipnet@tcc.hyver.org', 'Email officiel', 'text', 'Contacts et paiement'),
    ('wa1', '+228 96 48 89 33', 'WhatsApp 1', 'text', 'Contacts et paiement'),
    ('wa2', '+228 70 45 72 58', 'WhatsApp 2', 'text', 'Contacts et paiement'),
    ('wa3', '+228 91 07 41 80', 'WhatsApp 3', 'text', 'Contacts et paiement'),
    ('tmoney1', '+228 70 45 72 58', 'Tmoney 1', 'text', 'Contacts et paiement'),
    ('tmoney2', '+228 91 07 41 80', 'Tmoney 2', 'text', 'Contacts et paiement'),
    ('flooz1', '+228 96 48 89 33', 'Flooz', 'text', 'Contacts et paiement'),
    ('pitch_title', 'Une entreprise se fait attaquer en direct, puis se défend.', 'Accueil : titre de présentation', 'text', 'Page d’accueil'),
    ('pitch_text', 'Le matin, la Red Team attaque une entreprise fictive devant vous. Ensuite, la Blue Team détecte l’intrusion, comprend ce qui s’est passé et corrige. Vous suivez chaque étape et vous posez vos questions aux experts.\n\nTout se déroule sur une infrastructure simulée. À partir du Pass Exploit, vous avez un poste pour pratiquer vous-même.', 'Accueil : texte de présentation', 'textarea', 'Page d’accueil'),
    ('language', 'Français, supports techniques en anglais', 'Langue', 'text', 'Événement'),
    ('level', 'Débutant, intermédiaire ou expert', 'Niveau requis', 'text', 'Événement'),
    ('material', 'Ordinateur portable recommandé pour le lab', 'Matériel', 'text', 'Événement'),
    ('slideshow_effect', 'zoom', 'Effet des diaporamas', 'select:zoom,fade,slide', 'Diaporamas'),
    ('slideshow_interval', '6', 'Durée de chaque image (secondes)', 'number', 'Diaporamas'),
    ('media_logo', '', '', 'media', ''),
    ('media_hero', '', '', 'media', ''),
    ('media_ticker', '', '', 'media', ''),
    ('media_page_apropos', '', '', 'media', ''),
    ('media_page_intervenants', '', '', 'media', ''),
    ('media_page_programme', '', '', 'media', ''),
    ('media_page_partenaires', '', '', 'media', ''),
    ('media_page_contact', '', '', 'media', ''),
]
DEFAULTS = {k: d for k, d, *_ in SETTINGS}

PASSES = [
    dict(code='recon', nom='Recon', description='Vivre la journée complète', ordre=1, places=1, capacite=100, parent_code=None,
         price_early=4000, price_student=5000, price_pro=10000, price_pro_early=None,
         features='Accès à la journée complète\nRestauration : déjeuner et pauses\nKit participant PDF (panorama des menaces, checklist, playbook) et goodies\nAccès observateur au lab : exercice guidé de 30 min sur poste partagé\nSpeed networking et coin recrutement\nAttestation nominative numérotée, vérifiable par QR code'),
    dict(code='exploit', nom='Exploit', description='Pratiquer sur un poste individuel', ordre=2, places=1, capacite=50, parent_code='recon',
         price_early=8500, price_student=10000, price_pro=15000, price_pro_early=None,
         features='Poste individuel au lab toute la journée\nExercices pratiques toute la journée\nAccès au lab en ligne pendant 7 jours après l’événement'),
    dict(code='root', nom='Root', description='Un mois de mentorat', ordre=3, places=1, capacite=20, parent_code='exploit',
         price_early=20000, price_student=25000, price_pro=35000, price_pro_early=None,
         features='Mentorat personnalisé 1 mois : 4 sessions (janvier 2027)\nAccès illimité au lab pratique\nCanal privé avec les experts\nCertificat de compétences délivré à l’issue du parcours\nPaiement en 2 fois possible'),
    dict(code='legende', nom='Légende', description='Trois mois de mentorat', ordre=4, places=1, capacite=10, parent_code='root',
         price_early=40000, price_student=50000, price_pro=60000, price_pro_early=None,
         features='Mentorat personnalisé 3 mois : 12 sessions (janvier à mars 2027)\nPrésentation du projet final devant les partenaires\nMise en relation avec les experts et les partenaires\nAccompagnement carrière\nLimité à 10 places, paiement en 2 fois possible'),
    dict(code='entreprise', nom='Pack Entreprise', description='Former plusieurs collaborateurs', ordre=5, places=3, capacite=None, parent_code=None,
         price_early=None, price_student=None, price_pro=75000, price_pro_early=None,
         features='3 Pass Exploit professionnels\nFacture pro forma sur demande\nRapport de synthèse de la journée envoyé à la DSI\nLogo « entreprise participante » sur les supports de l’événement\nParticipants nominatifs modifiables jusqu’au 17 décembre'),
]

# Tarifs de groupe (prix par personne). Extensible depuis l'administration : « Tarifs de groupe ».
GROUP_TARIFFS = [
    dict(pass_code='recon', min_qty=5, categorie='tous', prix=3500),
    dict(pass_code='exploit', min_qty=5, categorie='tous', prix=8000),
]

# Contenus d'origine des pass : sert à la migration, qui ne remplace un contenu
# que s'il est encore strictement identique à celui d'origine (jamais une modification de l'admin).
LEGACY_FEATURES = {'recon': 'Accès à la journée complète\nRestauration : déjeuner et pauses\nKit participant PDF et goodies\nAccès observateur au lab : exercice guidé de 30 min\nSpeed networking et coin recrutement\nAttestation nominative numérotée, vérifiable par QR code', 'exploit': 'Tout le Pass Recon\nPoste individuel au lab toute la journée\nAccès au lab en ligne pendant 7 jours', 'root': 'Tout le Pass Exploit\nMentorat personnalisé : 1 mois, 4 sessions (janvier 2027)\nAccès illimité au lab pratique\nSuivi par des experts sur un canal dédié\nCertificat de compétences à l’issue du parcours\nPaiement en 2 fois possible', 'legende': 'Tout le Pass Root\nMentorat personnalisé : 3 mois, 12 sessions (janvier à mars 2027)\nMise en relation avec les experts\nProjet final présenté devant les partenaires\n10 places seulement, paiement en 2 fois possible', 'entreprise': '3 Pass Exploit professionnels\nLogo « entreprise participante » sur les supports\nRapport de synthèse de la journée envoyé à la DSI\nPlaces nominatives modifiables jusqu’au 17 décembre\nFacture pro forma sur demande'}
PASS_DEFAULTS_BY_CODE = {p['code']: p for p in PASSES}

SLOTS = [
    ('08h00', '08h30', 'Accueil et réception des participants', 'Orientation, enregistrement et remise des badges, petit-déjeuner de bienvenue, premiers échanges et installation.', 'accueil'),
    ('08h30', '09h00', 'Cérémonie d’ouverture et keynote inaugurale', '« Pourquoi la cybersécurité est-elle devenue un enjeu stratégique pour les entreprises ? » Mot de bienvenue, objectifs de la journée, données et cas concrets sur les conséquences financières, opérationnelles et réputationnelles d’une cyberattaque.', 'ouverture'),
    ('09h00', '09h15', 'Présentation du scénario et du déroulement', 'Format et séquences de l’événement, entreprise fictive et son environnement informatique, objectifs techniques et interactions entre Red Team et Blue Team.', 'autre'),
    ('09h20', '10h30', 'Module 1 : Red Team, phase offensive', 'Comprendre comment un attaquant compromet un système d’information en exploitant ses vulnérabilités. Scénarios d’attaque contrôlés sur l’environnement fictif, vulnérabilités et risques mis en évidence, chaque étape de l’approche offensive expliquée.', 'red'),
    ('10h30', '11h00', 'Échanges techniques avec les experts Red Team', 'Questions-réponses avec le public : techniques et outils utilisés, vulnérabilités exploitées et leurs conséquences, réalités du métier de la sécurité offensive.', 'autre'),
    ('11h00', '12h00', 'Pause déjeuner et networking', 'Déjeuner des participants et des intervenants, échanges informels et réseautage.', 'pause'),
    ('12h00', '12h30', 'Installation de la séquence défensive', 'Vérification de l’environnement technique, préparation des outils de détection, transition entre phase offensive et phase défensive.', 'autre'),
    ('12h30', '13h40', 'Module 2 : Blue Team, phase défensive', 'Comprendre comment détecter, analyser et répondre aux menaces visant un système d’information : surveillance et détection, analyse des traces laissées par la phase offensive, réponse aux incidents, protection et remédiation.', 'blue'),
    ('13h40', '14h00', 'Échanges techniques avec les experts Blue Team', 'Questions-réponses avec le public : mécanismes de détection, stratégies de défense, outils et bonnes pratiques de la sécurité défensive.', 'autre'),
    ('14h00', '15h00', 'Talk Panel : intelligence artificielle et cybersécurité', '« L’intelligence artificielle face aux nouvelles menaces : quelles opportunités pour la cybersécurité et la défense des systèmes d’information en Afrique ? » Retours d’expérience, usages de l’IA en sécurité offensive et défensive, opportunités, limites et risques, questions du public.', 'panel'),
    ('15h00', '15h30', 'Clôture et networking', 'Synthèse des enseignements, remerciements aux experts, partenaires et participants, mot de clôture, photo de groupe et échanges professionnels.', 'ouverture'),
]

OBJECTIVES = [
    ('Simuler des attaques réelles', 'Reproduire sur un réseau d’entreprise simulé les vecteurs d’attaque les plus courants : phishing, compromission d’Active Directory, ransomware.'),
    ('Décrypter les APT', 'Montrer en direct les techniques d’exploitation et les outils utilisés par les groupes APT.'),
    ('Défendre et remédier', 'Présenter les mesures de remédiation et les bonnes pratiques de défense applicables dès le lendemain.'),
    ('Sensibiliser les décideurs', 'Faire prendre conscience aux DSI, RSSI et dirigeants des risques cyber concrets de leurs organisations.'),
    ('Fédérer l’écosystème', 'Créer un réseau entre étudiants, professionnels IT et experts de la cybersécurité au Togo.'),
    ('Prolonger par le mentorat', 'Offrir aux détenteurs des Pass Root et Légende un vrai démarrage de montée en compétences.'),
]


AUDIENCE = [
    ('Étudiants et jeunes professionnels', 'Étudiants en informatique, cybersécurité ou réseaux, de toute école. Pass Recon à Légende au tarif étudiant.'),
    ('Professionnels IT', 'Administrateurs système, développeurs et techniciens en poste. Tarif professionnel, avec reçu officiel pour remboursement par l’employeur.'),
    ('Entreprises et administrations', 'DSI qui souhaitent former plusieurs collaborateurs en même temps grâce au Pack Entreprise : 3 places Exploit.'),
    ('Décideurs et invités', 'DSI, RSSI, DG et responsables IT d’entreprises et d’administrations, sur invitation officielle.'),
]
APPORTS = [('7', 'jours d’accès au lab en ligne, dès le Pass Exploit'), ('12', 'sessions de mentorat avec le Pass Légende'),
           ('10', 'mesures dans la checklist du kit PDF'), ('1', 'attestation nominative vérifiable par QR code')]
FAQ = [
    ('Quel niveau faut-il avoir ?', 'Aucun prérequis : la journée est pensée pour les débutants comme pour les profils intermédiaires et experts.'),
    ('Que dois-je apporter ?', 'Un ordinateur portable est recommandé pour le lab. Le reste est fourni : badge, repas et kit participant.'),
    ('Comment payer ?', 'Après votre réservation, réglez le montant par Tmoney ou Flooz en indiquant votre référence. Notre équipe vous contacte sous 24 heures et votre place est réservée 48 heures.'),
    ('Puis-je payer en deux fois ?', 'Oui pour les Pass Root et Légende : 50 % à l’inscription et 50 % avant le 10 janvier 2027.'),
    ('Mon pass est-il remboursable ?', 'Les pass sont nominatifs, transférables jusqu’au 17 décembre 2026 et non remboursables, sauf annulation de l’événement.'),
]
ORGANIZER_DESC = 'Structure estudiantine du IPNET Institute of Technology, active dans la vulgarisation de la cybersécurité et de l’informatique à Lomé. Elle organise la masterclass et le TCC Hack & Defend.'


def seed():
    if not Block.query.first():
        for section, rows in (('audience', AUDIENCE), ('faq', FAQ)):
            db.session.add_all(Block(section=section, titre=a, texte=b, ordre=i) for i, (a, b) in enumerate(rows))
        db.session.add_all(Block(section='apport', valeur=v, titre=t, ordre=i) for i, (v, t) in enumerate(APPORTS))
    org = Partner.query.filter_by(nom='Tech Campus Club IPNET').first()
    if org and not org.description:
        org.description, org.tags = ORGANIZER_DESC, 'Cybersécurité,Étudiants,Lomé'
    if not Pass.query.first():
        db.session.add_all(Pass(**p) for p in PASSES)
    if not Slot.query.first():
        db.session.add_all(Slot(debut=a, fin=b, titre=c, description=d, type=t, ordre=i) for i, (a, b, c, d, t) in enumerate(SLOTS))
    if not Objective.query.first():
        db.session.add_all(Objective(titre=a, texte=b, ordre=i) for i, (a, b) in enumerate(OBJECTIVES))
    if not Partner.query.first():
        db.session.add(Partner(nom='Tech Campus Club IPNET', categorie='Organisateur', ordre=0, description=ORGANIZER_DESC, tags='Cybersécurité,Étudiants,Lomé'))
    db.session.commit()
