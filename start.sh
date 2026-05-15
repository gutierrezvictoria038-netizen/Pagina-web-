#!/bin/bash
cd ~/proyectoFinal_Seguridad
python3 app.py &
cloudflared tunnel run ciberdelate &
