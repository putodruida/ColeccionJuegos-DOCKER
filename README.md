# 🎮 Colección de Juegos - Docker / TrueNAS

Aplicación web ligera desarrollada en **Python** (con base de datos SQLite embebida) diseñada específicamente para gestionar, catalogar y organizar tu colección personal de videojuegos físicos y digitales, optimizada tanto para escritorios como para dispositivos móviles[cite: 16].

---

## ✨ Características Principales

* **Búsqueda Inteligente:** Filtra instantáneamente por título, plataforma, edición, código de juego, tienda o **código de barras**.
* **Búsqueda Automática de Portadas:** Conéctate con APIs públicas para buscar y autocompletar carátulas de juegos de forma automática.
* **Gestión de Ediciones Especiales:** Soporte para ediciones coleccionista, estándar, solo cartucho, solo *steelbook*[cite: 14], y control de pilas de guardado (SNES, Game Boy, etc.).
* **Tickets y Recibos:** Posibilidad de asociar facturas o tickets de compra en formato digital a cada juego.
* **Interfaz Adaptativa (Responsive Design):** Interfaz totalmente fluida que se adapta automáticamente a pantallas de PC, tablets y smartphones[cite: 16].
* **Barra de Acciones Fija:** Barra inferior estática con acceso rápido a las opciones de importación y exportación, accesible sin importar cuántos juegos tengas listados[cite: 15].
* **Copias de Seguridad (Backup):** Exporta e importa toda tu base de datos, carátulas y tickets en un cómodo archivo comprimido `.zip`[cite: 14].

---

## 🚀 Despliegue en TrueNAS (Docker Compose)

Para desplegar esta aplicación en tu servidor TrueNAS de forma independiente de rutas locales complejas, utiliza el siguiente archivo de configuración personalizado.

### Archivo YAML (`coleccion-juegos-truenas.yaml`)

```yaml
services:
  coleccion-juegos:
    image: python:3.11-slim
    container_name: coleccion-juegos
    restart: unless-stopped
    ports:
      - "49215:49215"
    environment:
      - DATA_DIR=/data
      - TZ=Europe/Madrid
    volumes:
      - coleccion-juegos-data:/data
    command: >
      sh -c "apt-get update && apt-get install -y curl && 
             curl -o /data/app.py [https://raw.githubusercontent.com/putodruida/ColeccionJuegos-DOCKER/main/app.py](https://raw.githubusercontent.com/putodruida/ColeccionJuegos-DOCKER/main/app.py) && 
             python3 /data/app.py"

volumes:
  coleccion-juegos-data:
    external: false
```

---

### 🔄 ¿Cómo Actualizar la Aplicación?
Gracias a la integración con este repositorio:

Realiza los cambios o mejoras que necesites en el archivo app.py y súbelos a tu GitHub.

En la interfaz de TrueNAS, simplemente haz un Restart (o Stop y Start) de la aplicación. El contenedor descargará automáticamente la última versión del código desde GitHub manteniendo tus datos y carátulas intactos de forma persistente en el volumen interno.

---

### 2. El código YAML resumido para TrueNAS

Si solo necesitas copiar el bloque YAML rápidamente para pegarlo en tu gestor de TrueNAS, es el siguiente:

```yaml
services:
  coleccion-juegos:
    image: python:3.11-slim
    container_name: coleccion-juegos
    restart: unless-stopped
    ports:
      - "49215:49215"
    environment:
      - DATA_DIR=/data
      - TZ=Europe/Madrid
    volumes:
      - coleccion-juegos-data:/data
    command: >
      sh -c "apt-get update && apt-get install -y curl && 
             curl -o /data/app.py https://raw.githubusercontent.com/putodruida/ColeccionJuegos-DOCKER/main/app.py && 
             python3 /data/app.py"

volumes:
  coleccion-juegos-data:
    external: false
