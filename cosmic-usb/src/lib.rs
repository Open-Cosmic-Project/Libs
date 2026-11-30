#![deny(warnings)]

//! # cosmic-usb
//!
//! Biblioteca de transporte USB para comunicación con dispositivos CosmicOS.

use thiserror::Error;

/// Errores del transporte USB.
#[derive(Debug, Error)]
pub enum UsbError {
    /// No se encontró ningún dispositivo.
    #[error("No se encontró ningún dispositivo CosmicOS")]
    NoDeviceFound,
    /// Error de conexión con el dispositivo.
    #[error("Error de conexión: {0}")]
    ConnectionError(String),
    /// Error al enviar datos.
    #[error("Error al enviar datos: {0}")]
    SendError(String),
}

/// Información de un dispositivo CosmicOS conectado.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Número de serie del dispositivo.
    pub serial: String,
    /// Modelo del dispositivo.
    pub model: String,
    /// Estado de conexión.
    pub state: String,
    /// Producto (para identificar modo).
    pub product: String,
}

/// Transporte USB para comunicación con dispositivos CosmicOS.
pub struct UsbTransport;

impl UsbTransport {
    /// Crea una nueva instancia de transporte USB.
    pub fn new() -> Self {
        Self
    }

    /// Escanea los dispositivos CosmicOS conectados por USB.
    pub fn scan_devices(&self) -> Result<Vec<DeviceInfo>, UsbError> {
        log::debug!("Escaneando dispositivos USB CosmicOS...");
        // Simulamos la detección de dispositivos.
        Ok(vec![
            DeviceInfo {
                serial: "SN-9988776655".to_string(),
                model: "Cosmic Phone".to_string(),
                state: "usb_connected".to_string(),
                product: "cosmic_device".to_string(),
            },
        ])
    }

    /// Escanea específicamente dispositivos en modo fastboot.
    pub fn scan_fastboot_devices(&self) -> Result<Vec<DeviceInfo>, UsbError> {
        log::debug!("Escaneando dispositivos en modo fastboot...");
        // Filtro simulado: en producción usaría VendorID/ProductID
        Ok(vec![
            DeviceInfo {
                serial: "SN-9988776655".to_string(),
                model: "Cosmic Phone".to_string(),
                state: "fastboot".to_string(),
                product: "fastboot_mode".to_string(),
            },
        ])
    }

    /// Envía un bloque de datos al dispositivo.
    /// En producción, esto interactuaría con la API de USB del kernel.
    pub fn send_data(&self, device_id: &str, data: &[u8]) -> Result<(), UsbError> {
        log::debug!("Enviando {} bytes a dispositivo {}", data.len(), device_id);
        // Stub: éxito simulado
        Ok(())
    }

    /// Recibe un bloque de datos del dispositivo.
    pub fn receive_data(&self, device_id: &str, size: usize) -> Result<Vec<u8>, UsbError> {
        log::debug!("Recibiendo {} bytes de dispositivo {}", size, device_id);
        // Stub: retorno de datos simulado
        Ok(vec![0u8; size])
    }
}

impl Default for UsbTransport {
    fn default() -> Self {
        Self::new()
    }
}
