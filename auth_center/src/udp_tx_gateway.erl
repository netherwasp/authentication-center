-module(udp_tx_gateway).
-behaviour(gen_statem).

-export([stop/0, start_link/0]).
-export([init/1, callback_mode/0, handle_event/4, terminate/3, code_change/4]).
-record(record, {port, ip, key}).

stop() ->
    gen_statem:stop(?MODULE).

start_link() ->
    gen_statem:start_link({global, ?MODULE}, ?MODULE, [], []).

init([Ip_address]) ->
    Key = <<"WBFi45C1d3">>,
    {ok, wait, #record{ip = Ip_address, key = Key}}.

%% state_functions | handle_event_function | [_, state_enter].
callback_mode() ->
    handle_event_function.


% handle_event(cast, {sender_ip_save, Sender_ip}, wait, Tx) ->
%     % io:format("sender ip saved ~lp~n", [Sender_ip]),
%     {keep_state, Tx#record{sender_ip = Sender_ip}};

% handle_event(cast, {sender_port_save, Sender_port}, wait, Tx) ->
%     % io:format("sender port saved ~lp~n", [Sender_port]),
%     {keep_state, Tx#record{sender_port = Sender_port}};

% ====================================================================================================
% handle_event(cast, {user_registered, Port, Sender_ip, Sender_port}, wait, Tx) ->
%     {ok, TX_GW_Socket} = gen_udp:open(0, [{ip, Tx#record.ip}, binary]),
%     io:format("Payload send~n"),
%     gen_udp:send(TX_GW_Socket, Sender_ip, Sender_port, <<"user_registered">>),
%     gen_udp:close(TX_GW_Socket),
%     {next_state, wait, Tx};

% handle_event(state_timeout, [_Old_state, _EventContent], _Server_state, Server_data) ->
%     io:format("timeout ~lp~n", [_Old_state]),
%     {next_state, _Old_state, Server_data, {next_event, cast, _EventContent}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {payload_send, Sender_ip, Sender_port, Payload}, wait, Tx) ->
    {ok, TX_GW_Socket} = gen_udp:open(0, [{ip, Tx#record.ip}, binary]),
    io:format("Payload send ~p~n", [Payload]),
    gen_udp:send(TX_GW_Socket, Sender_ip, Sender_port, Payload),
    gen_udp:close(TX_GW_Socket),
    {next_state, wait, Tx};

handle_event(cast, {payload_send, Sender_ip, Sender_port, Payload}, payload_sending, Tx) ->
    {ok, TX_GW_Socket} = gen_udp:open(0, [{ip, Tx#record.ip}, binary]),
    io:format("Payload send ~p~n", [Payload]),
    gen_udp:send(TX_GW_Socket, Sender_ip, Sender_port, Payload),
    gen_udp:close(TX_GW_Socket),
    {next_state, wait, Tx};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {message_rand_generate, Port, Sender_ip, Sender_port, Auth_token, IDs}, wait, Tx) ->
    Message_rand = lists:map(fun(_) -> <<Rand:128, _/bitstring>> = binary:encode_unsigned(rand:uniform(trunc(math:pow(2, 128))) bxor trunc(math:pow(2, 128) - 1)), Rand end, lists:seq(1,6)),
    Message_rand_binary = lists:map(fun(Rand) -> binary:encode_unsigned(Rand) end, Message_rand),
    {next_state, {app, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx], {next_event, cast, {lfsr_generate, Message_rand}}};

handle_event(cast, {lfsr_generate, Message_rand}, {app, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx]) ->
    gen_statem:cast({global, auth_lfsr}, {lfsr_generate, ?MODULE, lfsr_generated, Message_rand}),
    {next_state, {app, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx], [{state_timeout, 500, [{app, lfsr_generating}, {lfsr_generate, Message_rand}]}]};

handle_event(cast, {lfsr_generated, LFSR}, {app, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx]) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    LFSR_rand = <<LFSR1/binary, LFSR2/binary>>,
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    {next_state, {app, pseudo_key_generating}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx], {next_event, cast, {pseudo_key_generate, LFSR_key_hash}}};

handle_event(cast, {pseudo_key_generate, LFSR_key_hash}, {app, pseudo_key_generating}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx]) ->
    gen_statem:cast({global, auth_key_gen}, {pseudo_key_generate, udp_tx_gateway, aad_create, Tx#record.key, LFSR_key_hash}),
    {next_state, {app, aes_256_gcm_encrypting}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx],[{state_timeout, 500, [{app, pseudo_key_generating}, {pseudo_key_generate, LFSR_key_hash}]}]};

handle_event(cast, {aad_create, Pseudo_key}, {app, aes_256_gcm_encrypting}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, Auth_token, IDs, Tx]) ->
    LFSR_id_hash = crypto:hash(sha3_256, LFSR_rand),
    Temp_ids = list_to_binary(lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, IDs)),
    Raw_Message = <<Port:16, Auth_token:32/bytes>>,
    io:format("Raw_message size: ~lp~n", [byte_size(Raw_Message)]),
    Message_rand = list_to_binary(Message_rand_binary),
    Sequence_number = <<0:16>>,
    Message_type = <<"00000000">>,
    Size = bit_size(Raw_Message),
    Message_size = <<Size:64>>,
    Reserved = <<1,1,1,1,1,1,1,1,1,1>>,
    AAD = list_to_binary([Temp_ids, Message_rand, Sequence_number, Message_type, Message_size, Reserved]),
    {keep_state, Tx, {next_event, cast, {aes_256_gcm_encrypt, Raw_Message, AAD, IV, Pseudo_key, Sender_ip, Sender_port}}};

handle_event(cast, {aes_256_gcm_encrypt,Raw_Message, AAD, IV, Pseudo_key, Sender_ip, Sender_port}, {app, aes_256_gcm_encrypting}, Tx) ->
    {AES_Encrypted_message, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, Raw_Message, AAD, true),
    Payload = list_to_binary([AAD, Tag, AES_Encrypted_message]),
    {next_state, payload_sending, Tx, {next_event, cast, {payload_send, Sender_ip, Sender_port, Payload}}};
% ====================================================================================================

% ====================================================================================================
handle_event(cast, {message_rand_generate, Port, Sender_ip, Sender_port, IDs}, wait, Tx) ->
    Message_rand = lists:map(fun(_) -> <<Rand:128, _/bitstring>> = binary:encode_unsigned(rand:uniform(trunc(math:pow(2, 128))) bxor trunc(math:pow(2, 128) - 1)), Rand end, lists:seq(1,6)),
    Message_rand_binary = lists:map(fun(Rand) -> binary:encode_unsigned(Rand) end, Message_rand),
    {next_state, {user, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx], {next_event, cast, {lfsr_generate, Message_rand}}};

handle_event(cast, {lfsr_generate, Message_rand}, {user, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx]) ->
    gen_statem:cast({global, auth_lfsr}, {lfsr_generate, ?MODULE, lfsr_generated, Message_rand}),
    {next_state, {user, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx], [{state_timeout, 500, [{user, lfsr_generating}, {lfsr_generate, Message_rand}]}]};

handle_event(cast, {lfsr_generated, LFSR}, {user, lfsr_generating}, [Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx]) ->
    [LFSR1, LFSR2, LFSR3, LFSR4, LFSR5, LFSR6] = LFSR,
    LFSR_rand = <<LFSR1/binary, LFSR2/binary>>,
    IV = <<LFSR3/binary, LFSR4/binary>>,
    LFSR_key_hash = crypto:hash(sha3_256, <<LFSR5/binary, LFSR6/binary>>),
    {next_state, {user, pseudo_key_generating}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx], {next_event, cast, {pseudo_key_generate, LFSR_key_hash}}};

handle_event(cast, {pseudo_key_generate, LFSR_key_hash}, {user, pseudo_key_generating}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx]) ->
    gen_statem:cast({global, auth_key_gen}, {pseudo_key_generate, udp_tx_gateway, aad_create, Tx#record.key, LFSR_key_hash}),
    {next_state, {user, aes_256_gcm_encrypting}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx],[{state_timeout, 500, [{user, pseudo_key_generating}, {pseudo_key_generate, LFSR_key_hash}]}]};

handle_event(cast, {aad_create, Pseudo_key}, {user, aes_256_gcm_encrypting}, [LFSR_rand, IV, Message_rand_binary, Port, Sender_ip, Sender_port, IDs, Tx]) ->
    LFSR_id_hash = crypto:hash(sha3_256, LFSR_rand),
    Temp_ids = list_to_binary(lists:map(fun(Hash) -> Xor_hash = binary:encode_unsigned(binary:decode_unsigned(Hash) bxor binary:decode_unsigned(LFSR_id_hash)), crypto:hash(sha3_256, Xor_hash) end, IDs)),
    IDs_binary = list_to_binary(IDs),
    Raw_Message = <<Port:16, IDs_binary:96/bytes>>,
    io:format("Raw_message size: ~lp~n", [byte_size(Raw_Message)]),
    Message_rand = list_to_binary(Message_rand_binary),
    Sequence_number = <<0:16>>,
    Message_type = <<"FFFFFFFF">>,
    Size = bit_size(Raw_Message),
    Message_size = <<Size:64>>,
    Reserved = <<1,1,1,1,1,1,1,1,1,1>>,
    AAD = list_to_binary([Temp_ids, Message_rand, Sequence_number, Message_type, Message_size, Reserved]),
    {keep_state, Tx, {next_event, cast, {aes_256_gcm_encrypt, Raw_Message, AAD, IV, Pseudo_key, Sender_ip, Sender_port}}};

handle_event(cast, {aes_256_gcm_encrypt,Raw_Message, AAD, IV, Pseudo_key, Sender_ip, Sender_port}, {user, aes_256_gcm_encrypting}, Tx) ->
    {AES_Encrypted_message, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Pseudo_key, IV, Raw_Message, AAD, true),
    Payload = list_to_binary([AAD, Tag, AES_Encrypted_message]),
    {next_state, payload_sending, Tx, {next_event, cast, {payload_send, Sender_ip, Sender_port, Payload}}};


handle_event(_EventType, _EventContent, _State, _Data) ->
    keep_state_and_data.

terminate(_Reason, _State, _Data) ->
    ok.

code_change(_OldVsn, State, Data, _Extra) ->
    {ok, State, Data}.
