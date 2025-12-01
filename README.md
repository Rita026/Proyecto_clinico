# Requisitos e Instalación #

Requisitos Previos

Python 3.x

PIP (Administrador de paquetes de Python)

Instalación de Dependencias

Ejecuta los siguientes comandos para instalar todas las librerías necesarias para el Backend:

# Navega a la carpeta principal del proyecto #
pip install Flask flask-cors
pip install cryptography
pip install argon2-cffi


Instrucciones de Uso

1. Iniciar el Servidor Backend

Asegúrate de estar en el directorio raíz del proyecto y ejecuta el archivo principal de Flask:

python Backend/app.py


El servidor se iniciará en http://127.0.0.1:5000.

2. Acceder al Frontend

Simplemente abre el archivo Frontend/index.html en tu navegador web. No requiere un servidor web adicional, ya que las llamadas a la API se hacen directamente al servidor Flask.

Flujo de Prueba

Autenticación: Usa la sección "Autenticación de Médico" para:

Registrar: Crea un nuevo usuario y contraseña. El Backend hasheará la contraseña con Argon2.

Iniciar Sesión: Ingresa las mismas credenciales para verificar el hash.

Guardar HME: Usa la sección "Guardar Historial Médico" para:

Ingresa un ID de paciente y un contenido.

El sistema cifrará, hasheará, firmará y cifrará la clave de sesión antes de almacenar los datos.

Ver HME: Usa la sección "Ver Historial Médico" para:

Ingresa el ID del paciente.

El servidor descifrará la clave de sesión, descifrará el HME y verificará la firma digital para asegurar su integridad y autenticidad.