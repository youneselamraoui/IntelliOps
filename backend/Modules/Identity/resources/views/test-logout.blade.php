
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Test de déconnexion</title>
</head>
<body>

    <h1>Test Single Logout</h1>

    <p>Vous êtes connecté à IntelliOps.</p>

    <form method="POST" action="{{ route('identity.logout') }}">
        @csrf

        <button type="submit">
            Se déconnecter
        </button>
    </form>

</body>
</html>
