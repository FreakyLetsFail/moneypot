FROM cowrie/cowrie:3.1.13@sha256:fc0be12a90824fbda8d0b943a1402f23f75c001371b71b4021d7eef5fdbdddb6
# This deployment has no database output or MongoDB client.
USER 0
RUN --network=none ["/cowrie/cowrie-env/bin/python3","-I","-B","-c","import pathlib,shutil,sysconfig; root=pathlib.Path(sysconfig.get_path('purelib')); [shutil.rmtree(p) for name in ('pymongo','pymongo-*.dist-info','bson','gridfs','txmongo','txmongo-*.dist-info') for p in root.glob(name)]"]
COPY --chmod=0644 check_listener.py /cowrie/check_listener.py
COPY --chmod=0644 cowrie_output.py /cowrie/cowrie-git/src/cowrie/output/moneypot.py
COPY --chmod=0644 cowrie/userdb.txt cowrie/cowrie.cfg /cowrie/cowrie-git/etc/
USER 999:999
