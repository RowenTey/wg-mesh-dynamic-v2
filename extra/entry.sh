#/bin/bash

cd ..
python3 entry.py
cd extra
ansible-playbook -i inventory.ini playbook.yaml