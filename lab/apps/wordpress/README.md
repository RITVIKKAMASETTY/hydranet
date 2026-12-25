# WordPress

The second application for the detector, used to test fine-tuning (see
`detection/FINE-TUNING-PLAN.md`). It runs the official WordPress and MariaDB images
in the namespace `hydranet-wordpress`.

```bash
python run.py --duration 240 --seed 1     # needs kubectl and Python 3.12, no packages
```

The first call installs the application with random passwords, kept in the Secret
`wordpress`. Every call records one run of normal use:

- **visitors** read pages, search and comment;
- **an editor** logs in, publishes posts and uploads images;
- **an operator** looks around with `kubectl exec`, backs up the database, and
  restarts or deletes Pods.

The seed sets how many visitors there are, how fast they are, and which operations
run. The run log goes to `runs/<run_id>/`, in the same format as `lab/traffic`. The
agent must record at the same time (`EXPORT_DIR`).

Fine-tune on the runs with `detection/finetune.sh wordpress lab/apps/wordpress/runs/*`.

Remove everything with `kubectl delete namespace hydranet-wordpress`.
