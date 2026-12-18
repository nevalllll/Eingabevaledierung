const express = require("express");
const Ajv = require("ajv");
const Joi = require("joi");
const multer = require("multer");
const net = require("net");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { fromFile } = require("file-type");

// =====================================
// EXPRESS SERVER
// =====================================

const app = express();

app.use(express.json({ limit: "1mb" }));

const PORT = process.env.PORT || 3000;

const CLAMAV_HOST = process.env.CLAMAV_HOST || "clamav";
const CLAMAV_PORT = Number(process.env.CLAMAV_PORT || 3310);

const TEMP_DIR = "/app/tmp";
const UPLOAD_DIR = "/app/storage/uploads";
const METADATA_DIR = "/app/storage/metadata";

for (const dir of [TEMP_DIR, UPLOAD_DIR, METADATA_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
}

// =====================================
// JOI: REQUEST VALIDIERUNG
// =====================================

// Prüfung des multipart/form-data Requests

const requestSchema = Joi.object({
    metadata: Joi.string().max(10000).required()
}).unknown(false).required();

// Prüfung der eigentlichen Metadaten

const metadataSchema = Joi.object({
    name: Joi.string().min(2).max(100).required(),
    nachname: Joi.string().min(2).max(100).required(),
    alter: Joi.number().integer().min(0).max(120).required(),
    beschreibung: Joi.string().max(500).allow("").optional()
}).unknown(false).required();

// =====================================
// AJV: JSON-SCHEMA
// =====================================

const ajv = new Ajv({
    allErrors: true,
    strict: true
});

const ajvSchema = {
    type: "object",
    properties: {
        id: {
            type: "string",
            minLength: 1
        },
        uploadedAt: {
            type: "string",
            format: "date-time"
        },
        metadata: {
            type: "object",
            properties: {
                name: { type: "string", minLength: 2 },
                nachname: { type: "string", minLength: 2 },
                alter: {
                    type: "integer",
                    minimum: 0,
                    maximum: 120
                },
                beschreibung: {
                    type: "string"
                }
            },
            required: ["name", "nachname", "alter"],
            additionalProperties: false
        },
        file: {
            type: "object",
            properties: {
                originalName: { type: "string" },
                mimeType: {
                    type: "string",
                    enum: [
                        "image/jpeg",
                        "image/png",
                        "application/pdf"
                    ]
                },
                size: {
                    type: "integer",
                    minimum: 1
                },
                sha256: {
                    type: "string",
                    pattern: "^[a-f0-9]{64}$"
                }
            },
            required: [
                "originalName",
                "mimeType",
                "size",
                "sha256"
            ],
            additionalProperties: false
        }
    },
    required: ["id", "uploadedAt", "metadata", "file"],
    additionalProperties: false
};

const ajvValidate = ajv.compile(ajvSchema);

// =====================================
// MULTER: TEMPORÄRER DATEI-UPLOAD
// =====================================

const upload = multer({
    dest: TEMP_DIR,

    limits: {
        fileSize: 10 * 1024 * 1024, // 10 MB
        files: 1,
        fields: 1
    }
});

// =====================================
// ERLAUBTE DATEIFORMATE
// =====================================

const allowedTypes = {
    jpg: "image/jpeg",
    png: "image/png",
    pdf: "application/pdf"
};

// =====================================
// MAGIC BYTES / MIME VALIDIERUNG
// =====================================

async function validateFile(file) {

    // Tatsächliches Format anhand der Dateiinhalte erkennen

    const detected = await fromFile(file.path);

    if (!detected) {
        throw new Error("Dateiformat konnte nicht erkannt werden.");
    }

    const expectedMime = allowedTypes[detected.ext];

    if (!expectedMime) {
        throw new Error("Dateiformat nicht erlaubt. Erlaubt: JPG, PNG, PDF.");
    }

    // MIME-Type des Uploads muss zum erkannten Format passen

    if (file.mimetype !== expectedMime) {
        throw new Error("MIME-Type stimmt nicht mit dem Dateiinhalt überein.");
    }

    // Auch die Dateiendung kontrollieren

    const extension = path.extname(file.originalname).toLowerCase();

    const expectedExtension = "." + detected.ext;

    if (extension !== expectedExtension) {
        throw new Error("Dateiendung stimmt nicht mit dem Dateiinhalt überein.");
    }

    return expectedMime;
}

// =====================================
// CLAMAV: TCP VIRUS SCAN
// =====================================

function scanWithClamAV(filePath) {

    return new Promise((resolve, reject) => {

        const socket = net.createConnection({
            host: CLAMAV_HOST,
            port: CLAMAV_PORT
        });

        const stream = fs.createReadStream(filePath);

        let response = "";
        let finished = false;

        function cleanup() {
            stream.destroy();
            socket.destroy();
        }

        function fail(error) {
            if (finished) return;

            finished = true;
            cleanup();
            reject(error);
        }

        socket.setTimeout(30000);

        socket.on("timeout", () => {
            fail(new Error("Zeitüberschreitung bei der Virenprüfung."));
        });

        socket.on("error", (error) => {
            fail(new Error("ClamAV nicht erreichbar: " + error.message));
        });

        socket.on("connect", () => {

            // ClamAV INSTREAM-Protokoll starten

            socket.write("zINSTREAM\0");

            stream.on("data", (chunk) => {

                // Länge des Datenblocks als 4-Byte Integer

                const header = Buffer.alloc(4);
                header.writeUInt32BE(chunk.length, 0);

                socket.write(header);
                socket.write(chunk);
            });

            stream.on("end", () => {

                // Null-Block beendet den Upload

                const end = Buffer.alloc(4);
                end.writeUInt32BE(0, 0);

                socket.write(end);
            });

            stream.on("error", fail);
        });

        socket.on("data", (data) => {

            response += data.toString();

            // ClamAV beendet die Antwort mit Null-Byte

            if (response.includes("\0")) {

                if (finished) return;
                finished = true;

                cleanup();

                const result = response.replace(/\0/g, "").trim();

                if (result.endsWith("OK")) {
                    resolve({
                        clean: true,
                        message: "Keine Viren gefunden."
                    });
                } else if (result.includes("FOUND")) {
                    resolve({
                        clean: false,
                        message: "Virus erkannt: " + result
                    });
                } else {
                    reject(new Error("Ungültige ClamAV-Antwort: " + result));
                }
            }

            if (response.length > 10000) {
                fail(new Error("ClamAV-Antwort zu groß."));
            }
        });

        socket.on("close", () => {
            if (!finished) {
                fail(new Error("ClamAV-Verbindung unerwartet geschlossen."));
            }
        });
    });
}

// =====================================
// SHA256 HASH ERSTELLEN
// =====================================

function calculateHash(filePath) {

    return new Promise((resolve, reject) => {

        const hash = crypto.createHash("sha256");

        const stream = fs.createReadStream(filePath);

        stream.on("data", chunk => hash.update(chunk));

        stream.on("end", () => resolve(hash.digest("hex")));

        stream.on("error", reject);
    });
}

// =====================================
// HAUPTROUTE: SICHERER DATEI-UPLOAD
// =====================================

app.post("/upload", (req, res) => {

    upload.single("file")(req, res, async (uploadError) => {

        let tempPath = req.file?.path;
        let finalPath = null;
        let metadataPath = null;

        try {

            // ---------------------------------
            // 1. MULTER FEHLER
            // ---------------------------------

            if (uploadError) {
                if (uploadError instanceof multer.MulterError) {
                    return res.status(400).json({
                        success: false,
                        message: "Upload fehlgeschlagen: " + uploadError.message
                    });
                }

                throw uploadError;
            }

            if (!req.file) {
                return res.status(400).json({
                    success: false,
                    message: "Keine Datei hochgeladen."
                });
            }

            // ---------------------------------
            // 2. JOI REQUEST VALIDIERUNG
            // ---------------------------------

            const requestResult = requestSchema.validate(req.body, {
                abortEarly: false
            });

            if (requestResult.error) {
                return res.status(400).json({
                    success: false,
                    message: "Request-Validierung fehlgeschlagen.",
                    errors: requestResult.error.details.map(
                        err => err.message
                    )
                });
            }

            // ---------------------------------
            // 3. JSON METADATEN EINLESEN
            // ---------------------------------

            let metadata;

            try {
                metadata = JSON.parse(req.body.metadata);
            } catch {
                return res.status(400).json({
                    success: false,
                    message: "Metadaten enthalten kein gültiges JSON."
                });
            }

            // ---------------------------------
            // 4. JOI METADATEN VALIDIERUNG
            // ---------------------------------

            const metadataResult = metadataSchema.validate(metadata, {
                abortEarly: false,
                convert: false
            });

            if (metadataResult.error) {
                return res.status(400).json({
                    success: false,
                    message: "Metadaten ungültig.",
                    errors: metadataResult.error.details.map(
                        err => err.message
                    )
                });
            }

            // ---------------------------------
            // 5. DATEIFORMAT VALIDIEREN
            // ---------------------------------

            const mimeType = await validateFile(req.file);

            // ---------------------------------
            // 6. DATEI-HASH BERECHNEN
            // ---------------------------------

            const sha256 = await calculateHash(req.file.path);

            // ---------------------------------
            // 7. JSON-DATENSATZ ERSTELLEN
            // ---------------------------------

            const dataset = {
                id: crypto.randomUUID(),

                uploadedAt: new Date().toISOString(),

                metadata: metadataResult.value,

                file: {
                    originalName: req.file.originalname,
                    mimeType: mimeType,
                    size: req.file.size,
                    sha256: sha256
                }
            };

            // ---------------------------------
            // 8. AJV JSON-SCHEMA VALIDIERUNG
            // ---------------------------------

            const valid = ajvValidate(dataset);

            if (!valid) {
                return res.status(400).json({
                    success: false,
                    message: "AJV: JSON-Schema-Validierung fehlgeschlagen.",
                    errors: ajvValidate.errors
                });
            }

            // ---------------------------------
            // 9. VIRUSSCAN MIT CLAMAV
            // ---------------------------------

            const scanResult = await scanWithClamAV(req.file.path);

            if (!scanResult.clean) {

                return res.status(400).json({
                    success: false,
                    message: "Datei wurde wegen eines Virus abgelehnt.",
                    virus: scanResult.message
                });
            }

            // ---------------------------------
            // 10. PERSISTENTE SPEICHERUNG
            // ---------------------------------

            const storedName = dataset.id + path.extname(req.file.originalname);

            finalPath = path.join(UPLOAD_DIR, storedName);

            metadataPath = path.join(
                METADATA_DIR,
                dataset.id + ".json"
            );

            // Datei erst nach erfolgreicher Prüfung speichern

            await fs.promises.copyFile(req.file.path, finalPath);

            // JSON-Datensatz persistent speichern

            await fs.promises.writeFile(
                metadataPath,
                JSON.stringify({
                    ...dataset,
                    storedFile: storedName,
                    virusScan: "clean"
                }, null, 2),
                { flag: "wx" }
            );

            // ---------------------------------
            // 11. ERFOLG
            // ---------------------------------

            return res.status(201).json({
                success: true,
                message: "Datei erfolgreich validiert und gespeichert.",
                scan: "clean",
                dataset: {
                    ...dataset,
                    storedFile: storedName,
                    virusScan: "clean"
                }
            });

        } catch (error) {

            console.error("Upload-Fehler:", error);

            // Bei Fehlern bereits gespeicherte Dateien entfernen

            if (finalPath) {
                await fs.promises.rm(finalPath, { force: true }).catch(() => {});
            }

            if (metadataPath) {
                await fs.promises.rm(metadataPath, { force: true }).catch(() => {});
            }

            return res.status(400).json({
                success: false,
                message: error.message || "Upload fehlgeschlagen."
            });

        } finally {

            // Temporäre Datei immer löschen

            if (tempPath) {
                await fs.promises.rm(tempPath, { force: true }).catch(() => {});
            }
        }
    });
});

// =====================================
// SERVER STARTEN
// =====================================

app.get("/health", (req, res) => {
    res.json({
        success: true,
        message: "Upload-Server läuft."
    });
});

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server läuft auf Port ${PORT}`);
});
