package com.leogao.authflow.oauth;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface LoginCodeRepository extends JpaRepository<LoginCode, String> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from LoginCode c where c.codeHash = :hash")
    Optional<LoginCode> lockByHash(@Param("hash") String hash);
}
