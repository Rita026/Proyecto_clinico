const API_URL = 'http://127.0.0.1:5000/api';

// --- Función para Guardar un Historial ---
async function saveRecord() {
    const recordId = document.getElementById('saveId').value;
    const content = document.getElementById('hmeContent').value;
    const statusDiv = document.getElementById('saveStatus');

    statusDiv.className = 'status';
    statusDiv.textContent = 'Guardando...';

    try {
        const response = await fetch(`${API_URL}/record/save`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ id: recordId, content: content }),
        });

        const result = await response.json();

        if (response.ok) {
            statusDiv.className = 'status success';
            statusDiv.textContent = `Éxito: ${result.message} (ID: ${result.id})`;
        } else {
            statusDiv.className = 'status error';
            statusDiv.textContent = ` Error: ${result.message}`;
        }
    } catch (error) {
        statusDiv.className = 'status error';
        statusDiv.textContent = `Error de conexión al servidor: ${error.message}`;
    }
}

// --- Función para Ver un Historial ---
async function viewRecord() {
    const recordId = document.getElementById('viewId').value;
    const statusDiv = document.getElementById('viewStatus');
    const contentPre = document.getElementById('decryptedContent');

    statusDiv.className = 'status';
    statusDiv.textContent = 'Buscando y Descifrando...';
    contentPre.textContent = '';

    try {
        const response = await fetch(`${API_URL}/record/view/${recordId}`);
        const result = await response.json();

        if (response.ok) {
            statusDiv.className = 'status success';
            statusDiv.textContent = `Éxito: ${result.message} - Firma: ${result.signature_status}`;
            contentPre.textContent = `CONTENIDO DESCIFRADO:\n${result.content}`;
        } else {
            statusDiv.className = 'status error';
            statusDiv.textContent = `Error: ${result.message}`;
            contentPre.textContent = 'Contenido NO disponible o corrupto.';
        }
    } catch (error) {
        statusDiv.className = 'status error';
        statusDiv.textContent = `Error de conexión al servidor: ${error.message}`;
    }
}

// --- Función para Registrar Usuario ---
async function registerUser() {
    const userId = document.getElementById('authId').value;
    const password = document.getElementById('authPassword').value;
    const statusDiv = document.getElementById('authStatus');

    statusDiv.className = 'status';
    statusDiv.textContent = 'Registrando...';

    try {
        const response = await fetch(`${API_URL}/auth/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId, password: password }),
        });

        const result = await response.json();

        if (response.ok) {
            statusDiv.className = 'status success';
            statusDiv.textContent = `Éxito: ${result.message}`;
        } else {
            statusDiv.className = 'status error';
            statusDiv.textContent = `Error: ${result.message}`;
        }
    } catch (error) {
        statusDiv.className = 'status error';
        statusDiv.textContent = `Error de conexión: ${error.message}`;
    }
}

// --- Función para Iniciar Sesión ---
async function loginUser() {
    const userId = document.getElementById('authId').value;
    const password = document.getElementById('authPassword').value;
    const statusDiv = document.getElementById('authStatus');

    statusDiv.className = 'status';
    statusDiv.textContent = 'Iniciando sesión...';

    try {
        const response = await fetch(`${API_URL}/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId, password: password }),
        });

        const result = await response.json();

        if (response.ok) {
            statusDiv.className = 'status success';
            statusDiv.textContent = `Éxito: ${result.message}`;
        } else {
            statusDiv.className = 'status error';
            statusDiv.textContent = `Fallo: ${result.message}`;
        }
    } catch (error) {
        statusDiv.className = 'status error';
        statusDiv.textContent = `Error de conexión: ${error.message}`;
    }
}