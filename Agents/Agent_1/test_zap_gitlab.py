from collections import Counter

from collectors.zap_gitlab_collector import ZapGitLabCollector
from normalizers.zap_normalizer import ZapNormalizer


def main():
    collector = ZapGitLabCollector()
    normalizer = ZapNormalizer()

    pipelines = collector.collect()
    print(f"Pipelines analysés : {len(pipelines)}")
    print(
        "ZAP mentionné dans .gitlab-ci.yml :",
        "oui" if collector.ci_file_has_zap() else "non"
    )

    events = []

    for pipeline in pipelines:
        if not collector.is_finished(pipeline):
            print(f"- pipeline {pipeline['id']} ignoré "
                  f"(statut : {pipeline['status']})")
            continue

        result = collector.inspect_pipeline(pipeline)

        if result is None:
            print(f"- pipeline {pipeline['id']} : pas de ZAP")
            continue

        print(f"- pipeline {pipeline['id']} : ZAP détecté via "
              f"{result['detection']}")
        events.extend(normalizer.normalize(result))

    if not events:
        print("\nAucun scan OWASP ZAP détecté.")
        return

    print(f"\nÉvénements générés : {len(events)}")
    print(dict(Counter(e.event_type for e in events)))

    for e in events:
        print("\n----------------------------------------")
        print("ID       :", e.id)
        print("Type     :", e.event_type, "|", e.severity)
        print("Message  :", e.message)

        if e.event_type == "SCAN" or e.event_type == "SECURITY_SCAN":
            print("Job      :", e.details.get("job_name"),
                  "->", e.details.get("job_status"))
            print("Scan     :", e.details.get("scan"))
            print("Artifact :", e.details.get("artifact"))


if __name__ == "__main__":
    main()