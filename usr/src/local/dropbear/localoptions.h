/*
 * This port's own.  One algorithm of each kind: those that need no large
 * integers, and that the 286 has assembly for (bsd).  The sizes suit a
 * 16-bit int and the 286's memory.
 */
#define DROPBEAR_CLI_LOCALTCPFWD 0
#define DROPBEAR_CLI_REMOTETCPFWD 0
#define DROPBEAR_CLI_AGENTFWD 0
#define DROPBEAR_CLI_PROXYCMD 0
#define DROPBEAR_CLI_NETCAT 0
#define DROPBEAR_USER_ALGO_LIST 0
#define DROPBEAR_AES128 0
#define DROPBEAR_AES256 0
#define DROPBEAR_ENABLE_CTR_MODE 0
#define DROPBEAR_RSA 0
#define DROPBEAR_ECDSA 0
#define DROPBEAR_SK_KEYS 0
#define DROPBEAR_DH_GROUP14_SHA256 0
#define DROPBEAR_DH_GROUP1_CLIENTONLY 0
#define DROPBEAR_SNTRUP761 0
#define DROPBEAR_MLKEM768 0
#define DROPBEAR_ECDH 0
#define DROPBEAR_USE_PASSWORD_ENV 0
#define DEFAULT_RECV_WINDOW 8192
#define RECV_MAX_PAYLOAD_LEN 8192
#define TRANS_MAX_PAYLOAD_LEN 4096
#define DROPBEAR_SVR_LOCALTCPFWD 0
#define DROPBEAR_SVR_REMOTETCPFWD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_SFTPSERVER 0
#define ED25519_PRIV_FILENAME "/etc/dropbear_host_key"
#define MAX_UNAUTH_PER_IP 4
#define MAX_UNAUTH_CLIENTS 8
#define DEFAULT_PATH "/bin:/usr/ucb:/usr/bin:/usr/local:/usr/games"
#define DEFAULT_ROOT_PATH "/sbin:/usr/sbin:/bin:/usr/ucb:/usr/bin:/usr/local"
