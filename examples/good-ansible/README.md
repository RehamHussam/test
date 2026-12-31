# good-ansible

Writes one settings file, in small groups. The default target matches no server.

```bash
ansible-playbook -i inventory site.yml -e target=web --check
```
