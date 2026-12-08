import logging , time , requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse
from requests.adapters import HTTPAdapter
from prometheus_queries import get_queries_for_client

logger = logging.getLogger(__name__)

class PrometheusCollector:

    def __init__(
        self,
        timeout: int = 15,
        max_retries: int = 3,
        retry_backoff: float = 1.0,
        max_workers: int = 5
    ):
        if timeout <= 0:
            raise ValueError("timeout doit être supérieur à zéro")

        if max_retries < 0:
            raise ValueError("max_retries ne peut pas être négatif")

        if max_workers <= 0:
            raise ValueError("max_workers doit être supérieur à zéro")

        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff
        self.max_workers = max_workers

    # --------------------------------------------------
    # 1. Validation de la configuration d'un client
    # --------------------------------------------------

    @staticmethod
    def _validate_client(client: dict[str, Any]) -> None:

        required_fields = ["client_id", "name", "url"]

        for field in required_fields:
            if not client.get(field):
                raise ValueError( f"Champ obligatoire manquant : {field}" )

        parsed_url = urlparse(client["url"])

        if parsed_url.scheme not in ("http", "https"):
            raise ValueError("L'URL doit utiliser HTTP ou HTTPS")

        if not parsed_url.netloc:
            raise ValueError("URL Prometheus invalide")

    # --------------------------------------------------
    # 2. Création de la session HTTP
    # --------------------------------------------------
    def _create_session( self, client: dict[str, Any] ) -> requests.Session:

        session = requests.Session()
        auth_config = client.get("auth", {})

        if auth_config.get("enabled", False):

            token = auth_config.get("token")

            if token:
                session.headers.update({ "Authorization": f"Bearer {token}" })

            else:
                username = auth_config.get("username")
                password = auth_config.get("password")

                if not username or password is None:
                    raise ValueError( "Configuration Basic Auth invalide" )

                session.auth = (username, password)

        session.headers.update({ "Accept": "application/json"  })

        adapter = HTTPAdapter(max_retries=0, pool_connections=10, pool_maxsize=10 )
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        return session

    # --------------------------------------------------
    # 3. Construction des paramètres Prometheus
    # --------------------------------------------------

    @staticmethod
    def _build_query_params( query_config: dict[str, Any] ) -> tuple[str, dict[str, Any]]:

        query_type = query_config.get("type", "instant")
        promql = query_config.get("promql")
        
        if not promql or not isinstance(promql, str):
            raise ValueError("Requête PromQL manquante ou invalide")

        params = { "query": promql }

        if query_type == "instant":

            if query_config.get("time") is not None:
                params["time"] = query_config["time"]

            endpoint = "/api/v1/query"

        elif query_type == "range":

            required = ["start", "end", "step"]

            for field in required:
                if query_config.get(field) is None:
                    raise ValueError( f"Paramètre obligatoire manquant : {field}" )

            params.update({
                "start": query_config["start"],
                "end": query_config["end"],
                "step": query_config["step"]    })

            endpoint = "/api/v1/query_range"

        else:
            raise ValueError( f"Type de requête non supporté : {query_type}" )

        return endpoint, params

    # --------------------------------------------------
    # 4. Exécution d'une requête Prometheus
    # --------------------------------------------------

    def _execute_query( self, session: requests.Session, client: dict[str, Any], query_name: str, query_config: dict[str, Any]) -> dict[str, Any]:

        collected_at = datetime.now( timezone.utc ).isoformat()

        base_result = {
            "client_id": client["client_id"],
            "client_name": client["name"],
            "platform": client.get("platform", "unknown"),
            "query_name": query_name,
            "category": query_config.get("category", "general"),
            "promql": query_config.get("promql"),
            "collected_at": collected_at,
            "success": False,
            "result_type": None,
            "result": [],
            "error": None
        }

        try:

            endpoint, params = self._build_query_params(  query_config  )

            url = client["url"].rstrip("/") + endpoint
            verify_tls = client.get("verify_tls", True)

            for attempt in range(self.max_retries + 1):

                try:

                    response = session.get(
                        url,
                        params=params,
                        timeout=self.timeout,
                        verify=verify_tls )

                    response.raise_for_status()
                    data = response.json()

                    if data.get("status") != "success":

                        raise ValueError(
                            data.get( "error", "Prometheus a retourné une erreur"  ) )

                    prometheus_data = data.get("data", {})

                    result = prometheus_data.get("result")

                    if not isinstance(result, list):
                        raise ValueError( "Format de résultat Prometheus invalide"  )

                    base_result.update({
                        "success": True,
                        "result_type": prometheus_data.get(
                            "resultType"
                        ),
                        "result": result
                    })

                    return base_result

                except requests.exceptions.HTTPError as error:

                    status_code = (
                        error.response.status_code
                        if error.response is not None
                        else None
                    )

                    retryable = ( status_code in (429, 500, 502, 503, 504) )

                    if not retryable:
                        raise

                    if attempt >= self.max_retries:
                        raise

                    time.sleep(
                        self.retry_backoff * (2 ** attempt)
                    )

                except (
                    requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout
                ):

                    if attempt >= self.max_retries:
                        raise

                    time.sleep(
                        self.retry_backoff * (2 ** attempt)
                    )

        except requests.exceptions.RequestException as error:

            logger.warning(
                "Échec de collecte Prometheus pour le client %s "
                "(requête %s): %s",
                client["client_id"],
                query_name,
                error
            )

            base_result["error"] = {
                "type": type(error).__name__,
                "message": str(error)
            }

        except (ValueError, TypeError, KeyError) as error:

            logger.warning(
                "Erreur de traitement Prometheus pour %s : %s",
                client["client_id"],
                error
            )

            base_result["error"] = {
                "type": type(error).__name__,
                "message": str(error)
            }

        return base_result

    # --------------------------------------------------
    # 5. Collecte de toutes les métriques d'un client
    # --------------------------------------------------

    def collect_from_client(
        self,
        client: dict[str, Any],
        queries: dict[str, dict[str, Any]]
    ) -> list[dict[str, Any]]:

        try:

            self._validate_client(client)

            with self._create_session(client) as session:

                results = []

                for query_name, query_config in queries.items():

                    result = self._execute_query(
                        session,
                        client,
                        query_name,
                        query_config
                    )

                    results.append(result)

                return results

        except (ValueError, TypeError) as error:

            logger.error(
                "Configuration invalide pour le client %s : %s",
                client.get("client_id", "unknown"),
                error
            )

            return [{
                "client_id": client.get("client_id", "unknown"),
                "client_name": client.get("name", "unknown"),
                "success": False,
                "result": [],
                "error": {
                    "type": type(error).__name__,
                    "message": str(error)
                }
            }]

    # --------------------------------------------------
    # 6. Collecte de tous les clients en parallèle
    # --------------------------------------------------

    
    def collect_all_clients(
        self,
        clients: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
    
        all_results = []
    
        if not clients:
            logger.warning("Aucun client Prometheus configuré")
            return all_results
    
        with ThreadPoolExecutor(
            max_workers=self.max_workers
        ) as executor:
    
            futures = {}
    
            for client in clients:
    
                try:
                    # Sélectionner les requêtes adaptées au client
                    client_queries = get_queries_for_client(client)
    
                    # Lancer la collecte de ce client
                    future = executor.submit(
                        self.collect_from_client,
                        client,
                        client_queries
                    )
    
                    futures[future] = client
    
                except (ValueError, TypeError, KeyError) as error:
    
                    logger.error(
                        "Impossible de préparer la collecte du client %s : %s",
                        client.get("client_id", "unknown"),
                        error
                    )
    
            # Récupérer les résultats au fur et à mesure
            for future in as_completed(futures):
    
                client = futures[future]
    
                try:
                    results = future.result()
                    all_results.extend(results)
    
                except Exception:
                    logger.exception(
                        "Erreur inattendue pendant la collecte du client %s",
                        client.get("client_id", "unknown")
                    )
    
        return all_results
    
