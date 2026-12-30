export class WpressError extends Error {
  constructor(message) {
    super(message);
    this.name = this.constructor.name;
  }
}

export class InvalidArchiveError extends WpressError {}
export class UnsupportedCompressionError extends WpressError {}
export class PasswordRequiredError extends WpressError {}
export class InvalidPasswordError extends WpressError {}
export class EntryNotFoundError extends WpressError {}
export class UnsafePathError extends WpressError {}
