-module(user_auth_center_handler).
-behaviour(gen_statem).

-export([stop/0, start/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {port, key, app_ids, user_id, session_keys, ids, sender_ip}).

stop() ->
    gen_statem:stop(?MODULE).

start() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init(_Args) ->
    Key = <<"WBFi45C1d3">>,
    App_ids = ["OS123_V000_121235123", "OB123_V001_113612100", "AS122_V001_122235613", "BS123_V002_887213212"],
    {ok, server_start, #record{key = Key, app_ids = App_ids}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.

% ====================================================================================================
handle_event(cast, {rx2_port_save, RX2_port}, server_start, Server) ->
    % io:format("port saved: ~lp~n", [RX2_port]),
    % io:format("TX_GW started~n"),
    {keep_state, Server#record{port = RX2_port}};

handle_event(cast, {sender_ip_save, Sender_ip}, server_start, Server) ->
    {keep_state, Server#record{sender_ip = Sender_ip}};

handle_event(cast, ip_request, server_start, _Server) ->
    % io:format("ip_requested~n"),
    {ok, Addrs} = inet:getifaddrs(),
    Source_ip = hd([Addr || {_, Opts} <- Addrs, {addr, Addr} <- Opts,size(Addr) == 4, Addr =/= {127,0,0,1}]),
    gen_statem:cast({global, udp_rx_gateway2}, {ip_update, Source_ip}),
    keep_state_and_data;

handle_event(state_timeout, [_Old_state, _EventContent], _Server_state, Server_data) ->
    io:format("timeout ~lp~n", [_Old_state]),
    {next_state, _Old_state, Server_data, {next_event, cast, _EventContent}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, server_start, Server) ->
    {next_state, lfsr_generate, Server, {next_event, cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}}};

handle_event(cast, {Sender_ip, AAD, Tag, AES_Encrypted_message, Message_rand}, lfsr_generate, Server) ->
    gen_statem:cast({global, auth_lfsr}, {lfsr_generate, ?MODULE, lfsr_generated, Message_rand}),
    {next_state, lfsr_generating, [Sender_ip, AAD, Tag, AES_Encrypted_message, Server], [{state_timeout, 500, [lfsr_generate, {AAD, Tag, AES_Encrypted_message, Message_rand}]}]};

handle_event(cast, {lfsr_generated, LFSR}, lfsr_generating, [Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) -> 
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    LFSR_id_hash = crypto:hash(sha3_256, <<LFSR1/binary, LFSR2/binary>>),
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    {next_state, pseudo_key_generating, [LFSR_id_hash, IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server], {next_event, cast, {pseudo_key_generate, LFSR_key_hash}}};

handle_event(cast, {pseudo_key_generate, LFSR_key_hash}, pseudo_key_generating, [LFSR_id_hash, IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) ->
    gen_statem:cast({global, auth_key_gen}, {pseudo_key_generate, ?MODULE, aes_256_gcm_decrypt, Server#record.key, LFSR_key_hash}),
    {next_state, aes_256_gcm_decrypting, [LFSR_id_hash, IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server], [{state_timeout, 500, [pseudo_key_generating, {pseudo_key_generate, LFSR_key_hash}]}]};

handle_event(cast, {aes_256_gcm_decrypt, Pseudo_key}, aes_256_gcm_decrypting, [LFSR_id_hash, IV, Sender_ip, AAD, Tag, AES_Encrypted_message, Server]) ->  
    case crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, AES_Encrypted_message, AAD, Tag, false) of
        <<Sender_port:16, Auth_token:32/bytes, Username_hash:32/bytes, Password_hash:32/bytes>> ->
            IDs = [Auth_token, Username_hash, Password_hash],
            <<Temp_ids_sender:96/bytes, _/bitstring>> = AAD,
            {next_state, temp_id_verifying, [Auth_token, Username_hash, Password_hash, Sender_ip, Sender_port, Server], {next_event, cast, {temp_id_verify, Temp_ids_sender, IDs, LFSR_id_hash}}};
        _Any ->
            {next_state, server_start, Server}
    end;

handle_event(cast, {temp_id_verify, Temp_ids_sender, IDs, LFSR_id_hash}, temp_id_verifying, [Auth_token, Username_hash, Password_hash, Sender_ip, Sender_port, Server]) ->
    Temp_ids = list_to_binary(lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, IDs)),
    case Temp_ids_sender of
        Temp_ids ->
            {next_state, auth_token_verifying, [Username_hash, Password_hash, Sender_ip, Sender_port, Server], {next_event, cast, {auth_token_verify, Auth_token}}};
        _Any ->
            gen_statem:cast({global, udp_tx_gateway}, {payload_send, Sender_ip, Sender_port, <<"transaction_error">>}),
            {next_state, server_start, Server}
    end;
    
handle_event(cast, {auth_token_verify, Auth_token}, auth_token_verifying, [Username_hash, Password_hash, Sender_ip, Sender_port, Server]) ->
    case ets:lookup(auth_token, Auth_token) of
        [{Auth_token, {App_id, _, _, _, _}}|_] ->
            {next_state, auth_token_decscription_updating, [Username_hash, Password_hash, Server], {next_event, cast, {auth_token_decscription_update, Auth_token, App_id, Sender_ip, Sender_port}}}           
    end;

handle_event(cast, {auth_token_decscription_update, Auth_token, App_id, Sender_ip, Sender_port}, auth_token_decscription_updating, [Username_hash, Password_hash, Server]) ->
    Now = calendar:datetime_to_gregorian_seconds(calendar:universal_time()),
    ets:insert(auth_token, {Auth_token, {App_id, Sender_port,   Sender_ip, Now, Now + 3600}}),
    {next_state, user_verifying, [Auth_token, Sender_ip, Sender_port, Server], {next_event, cast, {user_verify, Now, Username_hash, Password_hash}}};

handle_event(cast, {user_verify, Now, Username_hash, Password_hash}, user_verifying, [Auth_token, Sender_ip, Sender_port, Server]) ->
    case ets:lookup(user_id, {Username_hash, Password_hash}) of
        [{{Username_hash, Password_hash}, User_id}|_] ->
            ets:insert(users_online, {User_id, {Username_hash, Password_hash, Now}}),
            {next_state, session_generating, [Auth_token, User_id, Sender_ip, Sender_port, Server], {next_event, cast, {session_generate, <<"user_login">>, Now}}};
        [] ->
            ets:insert(user_id, {{Username_hash, Password_hash}, crypto:hash(sha3_256, <<10009123400001>>)}),
            ets:insert(users_online, {crypto:hash(sha3_256, <<10009123400001>>), {Username_hash, Password_hash, Now}}),
            gen_statem:cast({global, udp_tx_gateway}, {payload_send, Sender_ip, Sender_port, <<"user_registered">>}),
            {next_state, server_start, Server}
    end;

handle_event(cast, {session_generate, Reason, Now}, session_generating, [Auth_token, User_id, Sender_ip, Sender_port, Server]) ->
    Session_token = crypto:hash(sha3_256, list_to_binary([User_id, Reason])),
    ets:insert(session_token, {Session_token, {User_id, Auth_token, Reason, Now}}),
    IDs = [Auth_token, Session_token, User_id],
    gen_statem:cast({global, udp_tx_gateway}, {message_rand_generate, Server#record.port, Sender_ip, Sender_port, IDs}),
    {next_state, server_start, Server};

% ====================================================================================================
handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
