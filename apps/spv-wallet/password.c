/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* sigaction and termios are part of POSIX, Linux hides them in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include "password.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <btc/memory.h>

/* =================================== */
/* TERMINAL */
/* =================================== */

/* these stop the program while it waits for the input */
static const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
#define SIGNAL_COUNT (sizeof(signals) / sizeof(signals[0]))

static struct termios old_settings;
static struct sigaction old_actions[SIGNAL_COUNT];
static struct sigaction old_stop_action;

/* Without this, the terminal would stay without echo after Ctrl-C. SA_RESETHAND has restored the default action, so the
   signal stops the program as soon as this function returns */
static void on_signal(int number)
{
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_settings);
    raise(number);
}

static void show_input(void)
{
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_settings);
    for (size_t i = 0; i < SIGNAL_COUNT; i++)
        sigaction(signals[i], &old_actions[i], NULL);
    sigaction(SIGTSTP, &old_stop_action, NULL);
}

/* Don't show what somebody types, except for the end of the line. Nothing has changed after an error */
static bool hide_input(void)
{
    if (tcgetattr(STDIN_FILENO, &old_settings) != 0)
        return false;

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_handler = on_signal;
    action.sa_flags = SA_RESETHAND;
    for (size_t i = 0; i < SIGNAL_COUNT; i++)
        sigaction(signals[i], &action, &old_actions[i]);
    /* Ctrl-Z would give the shell a terminal without echo. NOFLSH: it doesn't delete what is already typed either */
    action.sa_handler = SIG_IGN;
    action.sa_flags = 0;
    sigaction(SIGTSTP, &action, &old_stop_action);

    struct termios settings = old_settings;
    settings.c_lflag &= ~(tcflag_t)ECHO;
    settings.c_lflag |= ECHONL | NOFLSH;
    const bool ok = tcsetattr(STDIN_FILENO, TCSAFLUSH, &settings) == 0;
    if (!ok)
        show_input();
    return ok;
}

/* =================================== */
/* INPUT */
/* =================================== */

/* what somebody has to type, with the texts of the errors */
typedef struct line_type_ {
    const char* missing;
    const char* too_long;
    const char* wrong_character;
} line_type;

static const line_type PASSWORD_LINE = {"there is no password in the input", "the password is too long",
                                        "a password can only have printable ASCII characters"};
static const line_type DESCRIPTOR_LINE = {"there is no descriptor in the input", "the descriptor is too long",
                                          "a descriptor can only have printable ASCII characters"};

/* Read one line, without its end. Byte by byte and without the buffer of stdio, so that there is no other copy of the
   line in the memory, and the next line stays in the input. Returns NULL or the text of an error */
static const char* read_line(const line_type* type, char line_out[PASSWORD_SIZE])
{
    size_t length = 0;
    for (;;) {
        char c;
        const ssize_t count = read(STDIN_FILENO, &c, 1);
        if (count < 0 && errno == EINTR)
            continue;
        if (count == 0 && isatty(STDIN_FILENO)) /* Ctrl-D isn't the end of a line */
            fprintf(stderr, "\n");
        if (count < 0 || (count == 0 && length == 0))
            return type->missing;
        if (count == 0 || c == '\n')
            break;
        if (length == PASSWORD_SIZE - 1)
            return type->too_long;
        line_out[length++] = c;
    }
    if (length > 0 && line_out[length - 1] == '\r') /* from Windows */
        length--;
    line_out[length] = 0;
    /* The wallet refuses them too. But it can't see a 0, which would make the password shorter, and then somebody would
       have typed it twice */
    for (size_t i = 0; i < length; i++) {
        if (line_out[i] < ' ' || line_out[i] > '~')
            return type->wrong_character;
    }
    return NULL;
}

static const char* ask_password(bool new_password, char password_out[PASSWORD_SIZE])
{
    fprintf(stderr, "%s", new_password ? "Password (press return for a wallet without encryption): " : "Password: ");
    const char* error = read_line(&PASSWORD_LINE, password_out);
    if (error || !new_password || !password_out[0])
        return error;

    char repeated[PASSWORD_SIZE];
    fprintf(stderr, "Repeat the password: ");
    error = read_line(&PASSWORD_LINE, repeated);
    if (!error && strcmp(password_out, repeated) != 0)
        error = "the two passwords are different";
    btc_mem_zero(repeated, sizeof(repeated));
    return error;
}

/* error: NULL if everything is fine. Returns the result of the public functions */
static bool finish(const char* error, char line_out[PASSWORD_SIZE])
{
    if (error) {
        btc_mem_zero(line_out, PASSWORD_SIZE);
        fprintf(stderr, "Error: %s\n", error);
    }
    return !error;
}

bool read_password(bool new_password, char password_out[PASSWORD_SIZE])
{
    const char* error;
    if (!isatty(STDIN_FILENO)) {
        error = read_line(&PASSWORD_LINE, password_out);
    } else if (hide_input()) {
        error = ask_password(new_password, password_out);
        show_input();
    } else {
        error = "the terminal can't hide the password";
    }
    return finish(error, password_out);
}

bool read_descriptor(char descriptor_out[DESCRIPTOR_SIZE])
{
    const char* error;
    if (!isatty(STDIN_FILENO)) {
        error = read_line(&DESCRIPTOR_LINE, descriptor_out);
    } else if (hide_input()) {
        fprintf(stderr, "Descriptor (it stays hidden): ");
        error = read_line(&DESCRIPTOR_LINE, descriptor_out);
        show_input();
    } else {
        error = "the terminal can't hide the descriptor";
    }
    return finish(error, descriptor_out);
}
