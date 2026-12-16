export class InvalidArgumentError extends Error {
  constructor(message?: string) {
    super(message || "Invalid argument provided.");
    this.name = "InvalidArgumentError";
  }
}

export class ExpiryError extends Error {
  constructor(message?: string) {
    super(message || "Expired argument provided.");
    this.name = "ExpiryError";
  }
}
