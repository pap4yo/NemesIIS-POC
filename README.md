# NemesIIS — CVE-2026-142748

<p align="center">
  Exploit funcional de la cadena de ejecución remota de código no autenticada
  <br>
  en <b>Microsoft IIS + ASP.NET Framework</b>.
</p>

---

##⚠️ **AVISO LEGAL — USO EXCLUSIVAMENTE EDUCATIVO Y EN ENTORNOS AUTORIZADOS**

> Esta herramienta se distribuye **únicamente con fines de investigación en seguridad, auditoría y pruebas de penetración**.
> El uso de esta herramienta contra sistemas sin **autorización explícita y por escrito** del propietario es **ilegal** en la mayoría de jurisdicciones y constituye un delito penal.
>
> El autor **no se hace responsable** del mal uso, daños directos o indirectos, ni de las consecuencias legales derivadas del uso indebido de este software.
> **Si no tienes permiso expreso para atacar el objetivo, NO uses esta herramienta.**

---
## ⚙️ Modo de uso:
```bash
# 1) Verificar que el objetivo es vulnerable y descubrir el candidato
python3 NemesIIS.py check --target http://127.0.0.1

# 2) Ejecutar un comando (usa la caché del paso 1)
python3 NemesIIS.py exec --target http://127.0.0.1 --cmd "whoami /all"

```

## Instalación

```bash
git clone https://github.com/pap4yo/NemesIIS-POC.git
cd NemesIIS-POC
chmod +x NemesIIS.py
```
