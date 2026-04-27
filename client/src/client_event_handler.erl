-module(client_event_handler).
-behaviour(gen_statem).

-export([stop/0, start/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {key, app_id, auth_token, session_token, user, user_id}).

stop() ->
    gen_statem:stop(?MODULE).

start() ->
    % {ok, Socket} = gen_udp:open(0, [binary]),
    % {ok, Port} = inet:port(Socket),
    % gen_udp:close(Socket),
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []),
    gen_statem:start_link({global, app_lfsr}, app_lfsr, [], []),
    gen_statem:start_link({global, app_key_gen}, app_key_gen, [], []),
    gen_statem:start_link({global, udp_tx_handler}, udp_tx_handler, [], []),
    gen_statem:start_link({global, udp_rx_handler}, udp_rx_handler, [], []).
    % gen_statem:cast({global, ?MODULE}, open).

init(_Args) ->
    {ok, idle, [0, #record{
        key = <<"WBFi45C1d3">>,
        app_id = "OS123_V000_121235123",
        auth_token = <<>>,
        session_token = <<>>,
        user_id = <<>>,
        user = []}]}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

% ====================================================================================================
handle_event(cast, open, idle, [Sequence, Client]) ->
    gen_statem:cast({global, udp_tx_handler}, {app_authenticate, Sequence, Client#record.app_id}),
    {next_state, idle, [Sequence + 1, Client]};

handle_event(cast, {app_authenticated, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, idle, [Sequence, Client]) ->
    gen_statem:cast({global, app_lfsr}, {lfsr_generate, ?MODULE, pseudo_key_generate, Message_rand}),
    {next_state, app_authenticated, [IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]};

handle_event(cast, {pseudo_key_generate, LFSR}, app_authenticated, [IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    % io:format("~lp~n", [LFSR]),
    LFSR_id_hash = crypto:hash(sha3_256, <<LFSR1/binary, LFSR2/binary>>),
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    gen_statem:cast({global, app_key_gen}, {pseudo_key_generate, ?MODULE, aes_256_gcm_decrypt, Client#record.key, LFSR_key_hash}),
    {keep_state, [LFSR_id_hash, IV, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]};

handle_event(cast, {aes_256_gcm_decrypt, Pseudo_key}, app_authenticated, [LFSR_id_hash, IV, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]) ->
    <<RX2_GW_Port:16, Auth_token:32/bytes>> = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, AES_Encrypted_message, AAD, Tag, false),
    case lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, [Auth_token, <<0:256>>, <<0:256>>]) of
        IDs ->
            {next_state, app_authenticated, [RX2_GW_Port, Destination_ip, Auth_token, Sequence, Client], {next_event, cast, temp_id_verified}};
        _Any ->
            {next_state, idle, [Sequence, Client]}
    end;

handle_event(cast, temp_id_verified, app_authenticated, [RX2_GW_Port, Destination_ip, Auth_token, Sequence, Client]) ->
    gen_statem:cast({global, udp_tx_handler}, {destination_save, Destination_ip, RX2_GW_Port}),
    io:format("App opened!~n"),
    {next_state, idle, [Sequence, Client#record{auth_token = Auth_token}]};
% ====================================================================================================
    
% ====================================================================================================
handle_event(cast, {user_login, Username, Password}, idle, [Sequence, Client]) ->
    case Client#record.auth_token of
        Auth_token ->
            IDs = [Auth_token|lists:map(fun(Cred) -> crypto:hash(sha3_256, list_to_binary(Cred)) end, [Username, Password])],
            % io:format("IDS: ~lp~n", [IDs]),
            gen_statem:cast({global, udp_tx_handler}, {user_authenticating, Sequence, IDs}),
            {next_state, idle, [Sequence + 1, Client#record{user = Username}]};
        <<>> ->
            keep_state_and_data
    end;

handle_event(cast, {user_authenticated, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, idle, [Sequence, Client]) ->
    gen_statem:cast({global, app_lfsr}, {lfsr_generate, ?MODULE, pseudo_key_generate, Message_rand}),
    {next_state, user_authenticated, [IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]};

handle_event(cast, {pseudo_key_generate, LFSR}, user_authenticated, [IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    % io:format("~lp~n", [LFSR]),
    LFSR_id_hash = crypto:hash(sha3_256, <<LFSR1/binary, LFSR2/binary>>),
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    gen_statem:cast({global, app_key_gen}, {pseudo_key_generate, ?MODULE, aes_256_gcm_decrypt, Client#record.key, LFSR_key_hash}),
    {keep_state, [LFSR_id_hash, IV, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]};

handle_event(cast, {aes_256_gcm_decrypt, Pseudo_key}, user_authenticated, [LFSR_id_hash, IV, IDs, Destination_ip, AAD, Tag, AES_Encrypted_message, Sequence, Client]) ->
    <<RX2_GW_Port:16, Auth_token:32/bytes, Session_token:32/bytes, User_id:32/bytes>> = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, AES_Encrypted_message, AAD, Tag, false),
    case lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, [Auth_token, Session_token, User_id]) of
        IDs ->
            {keep_state, [RX2_GW_Port, Destination_ip, Auth_token, Session_token, User_id, Sequence, Client], {next_event, cast, temp_id_verified}};
        [] ->
            keep_state_and_data
    end;

handle_event(cast, temp_id_verified, user_authenticated, [RX2_GW_Port, Destination_ip, Auth_token, Session_token, User_id, Sequence, Client]) ->
    gen_statem:cast({global, udp_tx_handler}, {destination_save, Destination_ip, RX2_GW_Port}),
    io:format("User logged in!~n"),
    {next_state, idle, [Sequence, Client#record{auth_token = Auth_token, session_token = Session_token, user_id = User_id}]};


handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
