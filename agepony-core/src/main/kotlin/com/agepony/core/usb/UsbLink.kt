package com.agepony.core.usb

/**
 * An exchange with a key plugged into the USB port failed (5.2.0). [reason] is what the app
 * shows; the message stays internal, like the NFC and PIV exceptions.
 */
class UsbLinkException(
    message: String,
    val reason: Reason = Reason.BAD_ANSWER,
    cause: Throwable? = null,
) : Exception(message, cause) {
    enum class Reason {
        /** The key went away mid-exchange, or stopped answering. */
        UNPLUGGED,

        /** Android's USB permission dialog was declined or went unanswered. */
        NO_PERMISSION,

        /** Another app holds the interface, or the key reports its channel busy. */
        BUSY,

        /** Not a key this transport can talk to. */
        NOT_SUPPORTED,

        /** The key or reader answered with something that doesn't parse or doesn't fit. */
        BAD_ANSWER,

        /** The key kept asking for more time and never answered. */
        TIMED_OUT,
    }
}
